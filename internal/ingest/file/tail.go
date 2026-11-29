// Package file follows log files across rename-and-create rotation and
// truncation.
//
// With copytruncate rotation, lines written between the copy and the truncation
// are lost: nothing reading the file can recover them.
package file

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"

	"ipfence/internal/store"
)

// headSize is how much of the start of a file identifies its content.
const headSize = 64

// Result reports one Poll.
type Result struct {
	// Missing means there is no file at the path.
	Missing bool
	// More means unread data remains because the budget ran out.
	More bool
	// Dropped counts lines longer than the limit.
	Dropped int
	Notices []string
}

type identity struct{ dev, inode uint64 }

// Tailer reads complete new lines from one path.
type Tailer struct {
	path    string
	maxLine int

	f      *os.File
	id     identity
	offset int64
	// head is the start of the file as it was when read, up to headSize.
	head []byte
	// skipping discards input up to the next newline.
	skipping bool

	saved *store.Cursor
	// attached is set after the first look at the path.
	attached bool
}

// NewTailer follows path, dropping lines longer than maxLine bytes.
func NewTailer(path string, maxLine int) *Tailer {
	return &Tailer{path: path, maxLine: maxLine}
}

// Restore resumes from a saved position. It must be called before Poll.
func (t *Tailer) Restore(c store.Cursor) {
	if c.Inode != 0 {
		t.saved = &c
	}
}

// Cursor is the position after the last complete line read.
func (t *Tailer) Cursor() store.Cursor {
	n := int(min(int64(len(t.head)), t.offset))
	return store.Cursor{
		Dev: t.id.dev, Inode: t.id.inode, Offset: t.offset,
		Head: hash(t.head[:n]), HeadLen: n,
	}
}

// Close releases the file.
func (t *Tailer) Close() error {
	if t.f == nil {
		return nil
	}
	f := t.f
	t.f = nil
	return f.Close()
}

func hash(b []byte) string {
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:16])
}

func readHead(f *os.File, n int) ([]byte, error) {
	b := make([]byte, n)
	got, err := f.ReadAt(b, 0)
	if errors.Is(err, io.EOF) {
		err = nil
	}
	return b[:got], err
}

// open attaches to the file at the path, choosing where to start.
func (t *Tailer) open(res *Result) error {
	f, id, size, err := openRegular(t.path)
	if errors.Is(err, fs.ErrNotExist) {
		res.Missing, t.attached = true, true
		return nil
	}
	if err != nil {
		return err
	}
	start := int64(0)
	t.skipping, t.head = false, nil
	switch {
	case t.saved != nil:
		c := t.saved
		head, herr := readHead(f, c.HeadLen)
		if herr != nil {
			f.Close()
			return herr
		}
		if (identity{c.Dev, c.Inode}) == id && size >= c.Offset && len(head) == c.HeadLen && (c.HeadLen == 0 || hash(head) == c.Head) {
			start = c.Offset
		} else {
			res.Notices = append(res.Notices, t.path+" was rotated or truncated while not being read; starting at the beginning of the current file")
		}
		t.saved = nil
	case !t.attached:
		// First sight of an existing file: history is not replayed. A line
		// already half written is skipped.
		start = size
		if size > 0 {
			last := make([]byte, 1)
			if _, err := f.ReadAt(last, size-1); err != nil {
				f.Close()
				return err
			}
			t.skipping = last[0] != '\n'
		}
	}
	t.f, t.id, t.offset, t.attached = f, id, start, true
	if start > 0 {
		if t.head, err = readHead(f, int(min(start, headSize))); err != nil {
			return err
		}
	}
	return nil
}

// checkTruncated restarts from the top if the content was replaced in place.
func (t *Tailer) checkTruncated(res *Result) error {
	fi, err := t.f.Stat()
	if err != nil {
		return err
	}
	changed := fi.Size() < t.offset
	if !changed && len(t.head) > 0 {
		head, err := readHead(t.f, len(t.head))
		if err != nil {
			return err
		}
		changed = !bytes.Equal(head, t.head)
	}
	if changed {
		t.offset, t.head, t.skipping = 0, nil, false
		res.Notices = append(res.Notices, t.path+" was truncated; lines written just before may have been missed")
	}
	return nil
}

// Poll reads about budget bytes of new lines. key identifies each record so a
// line read twice is counted once.
func (t *Tailer) Poll(budget int, emit func(line, key string)) (Result, error) {
	var res Result
	if t.f == nil {
		if err := t.open(&res); err != nil || t.f == nil {
			return res, err
		}
	} else if err := t.checkTruncated(&res); err != nil {
		return res, err
	}

	// The window always holds a whole line, so progress is guaranteed.
	buf := make([]byte, max(budget, t.maxLine+2))
	n, err := t.f.ReadAt(buf, t.offset)
	if err != nil && !errors.Is(err, io.EOF) {
		return res, err
	}
	data := buf[:n]
	base := t.offset
	pos := 0
	for {
		i := bytes.IndexByte(data[pos:], '\n')
		if i < 0 {
			break
		}
		line := data[pos : pos+i]
		at := base + int64(pos)
		pos += i + 1
		if t.skipping {
			t.skipping = false
			continue
		}
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
		if len(line) > t.maxLine {
			res.Dropped++
			continue
		}
		emit(string(line), fmt.Sprintf("%x:%x:%x:%s", t.id.dev, t.id.inode, at, hash(line)))
	}
	if rest := len(data) - pos; t.skipping || rest > t.maxLine+1 {
		// Consume an over-long line as it arrives instead of buffering it.
		if !t.skipping && rest > 0 {
			res.Dropped++
			t.skipping = true
		}
		pos = len(data)
	}
	t.offset = base + int64(pos)
	if want := int(min(t.offset, headSize)); len(t.head) < want {
		if t.head, err = readHead(t.f, want); err != nil {
			return res, err
		}
	}
	if n == len(buf) {
		res.More = pos > 0
		return res, nil
	}

	// At the end of this file: move on once a replacement is being written.
	// Until then the writer may still be using the renamed file.
	id, size, err := statRegular(t.path)
	switch {
	case errors.Is(err, fs.ErrNotExist):
	case err != nil:
		return res, err
	case id != t.id && size > 0:
		t.Close()
		t.attached = true
		res.More = true
	}
	return res, nil
}

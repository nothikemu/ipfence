// Package control is the single path for operator commands.
//
// While the daemon runs it holds the writer lock and commands reach it over a
// root-only Unix socket: one JSON request, one JSON response per connection.
// When it is not running the command line takes the same lock and calls Execute
// in process. Either way exactly one writer changes the database and firewall.
package control

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"time"

	"ipfence/internal/engine"
	"ipfence/internal/firewall"
	"ipfence/internal/netaddr"
	"ipfence/internal/status"
)

// Operations.
const (
	OpStatus  = "status"
	OpBan     = "ban"
	OpUnban   = "unban"
	OpAllow   = "allow"
	OpUnallow = "unallow"
	OpEnable  = "enable"
	OpDisable = "disable"
)

// Error codes.
const (
	CodeBadRequest     = "bad_request"
	CodeRefused        = "refused"
	CodeNotFound       = "not_found"
	CodeUnsafeFirewall = "unsafe_firewall"
	CodePermission     = "permission"
	CodeInternal       = "internal"
)

// maxDuration bounds manual ban durations.
const maxDuration = 10 * 365 * 24 * time.Hour

// Request is one operator command.
type Request struct {
	Op     string `json:"op"`
	Prefix string `json:"prefix,omitempty"`
	// A ban states either DurationSeconds or Permanent.
	DurationSeconds int64  `json:"duration_seconds,omitempty"`
	Permanent       bool   `json:"permanent,omitempty"`
	Reason          string `json:"reason,omitempty"`
	Note            string `json:"note,omitempty"`
	ResetHistory    bool   `json:"reset_history,omitempty"`
}

// Response answers a Request. Result may be set alongside an error when a
// change was recorded but could not be applied to the firewall.
type Response struct {
	OK     bool           `json:"ok"`
	Code   string         `json:"code,omitempty"`
	Error  string         `json:"error,omitempty"`
	Result *engine.Result `json:"result,omitempty"`
	Status *status.Report `json:"status,omitempty"`
}

// Ops carries out commands. Status is provided by whoever hosts the engine.
type Ops interface {
	Ban(context.Context, engine.BanRequest) (engine.Result, error)
	Unban(context.Context, netip.Prefix, bool) (engine.Result, error)
	Allow(context.Context, netip.Prefix, string) (engine.Result, error)
	Unallow(context.Context, netip.Prefix) (engine.Result, error)
	Enable(context.Context) error
	Disable(context.Context) (engine.Result, error)
	Status(context.Context) (status.Report, error)
}

func bad(msg string) Response { return Response{Code: CodeBadRequest, Error: msg} }

func failure(err error) Response {
	code := CodeInternal
	switch {
	case errors.Is(err, engine.ErrRefused):
		code = CodeRefused
	case errors.Is(err, engine.ErrNotBanned), errors.Is(err, engine.ErrNotFound):
		code = CodeNotFound
	case errors.Is(err, firewall.ErrUnsafe):
		code = CodeUnsafeFirewall
	case errors.Is(err, fs.ErrPermission):
		code = CodePermission
	}
	return Response{Code: code, Error: err.Error()}
}

func result(r engine.Result, err error) Response {
	if err != nil {
		resp := failure(err)
		if r.Recorded {
			resp.Result = &r
		}
		return resp
	}
	return Response{OK: true, Result: &r}
}

// Execute validates a request and carries it out.
func Execute(ctx context.Context, ops Ops, req Request) Response {
	switch req.Op {
	case OpStatus:
		s, err := ops.Status(ctx)
		if err != nil {
			return failure(err)
		}
		return Response{OK: true, Status: &s}
	case OpEnable:
		if err := ops.Enable(ctx); err != nil {
			return failure(err)
		}
		return Response{OK: true, Result: &engine.Result{Recorded: true, Message: "enforcement is enabled"}}
	case OpDisable:
		return result(ops.Disable(ctx))
	case OpBan, OpUnban, OpAllow, OpUnallow:
	default:
		return bad("unknown operation")
	}

	p, err := netaddr.ParsePrefix(req.Prefix)
	if err != nil {
		return bad(err.Error())
	}
	switch req.Op {
	case OpBan:
		switch {
		case req.Permanent == (req.DurationSeconds != 0):
			return bad("a ban needs exactly one of a duration or permanent")
		case req.DurationSeconds < 0 || req.DurationSeconds > int64(maxDuration/time.Second):
			return bad("ban duration is out of range (up to 10 years)")
		}
		return result(ops.Ban(ctx, engine.BanRequest{
			Prefix: p, Duration: time.Duration(req.DurationSeconds) * time.Second, Reason: req.Reason,
		}))
	case OpUnban:
		return result(ops.Unban(ctx, p, req.ResetHistory))
	case OpAllow:
		return result(ops.Allow(ctx, p, req.Note))
	default:
		return result(ops.Unallow(ctx, p))
	}
}

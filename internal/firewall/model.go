package firewall

import (
	"fmt"
	"slices"
	"strings"

	"ipfence/internal/product"
)

// Set names.
const (
	setBan4    = "ban4"
	setBan4Net = "ban4net"
	setBan6    = "ban6"
	setBan6Net = "ban6net"
	setAllow4  = "allow4"
	setAllow6  = "allow6"

	keyIPv4 = "ipv4_addr"
	keyIPv6 = "ipv6_addr"

	chainInput   = "input"
	chainForward = "forward"
)

// SetSpec is the required definition of a set.
type SetSpec struct {
	Name     string
	KeyType  string
	Interval bool
	Timeout  bool
}

// RuleSpec is one drop rule.
type RuleSpec struct {
	Comment  string
	IPv6     bool
	BanSet   string
	AllowSet string
}

// Signature is the canonical form of the rule body.
func (r RuleSpec) Signature() string {
	family := "4"
	if r.IPv6 {
		family = "6"
	}
	return "nfproto=" + family + " iifname!=lo saddr@" + r.BanSet + " saddr!@" + r.AllowSet + " counter drop"
}

// ChainSpec is the required definition of a base chain. Its hook has the same
// name as the chain, its type is filter and its policy accept.
type ChainSpec struct {
	Name     string
	Priority int
	Rules    []RuleSpec
}

// Spec is the complete expected structure of the table.
type Spec struct {
	InstallID string
	Priority  int
	Sets      []SetSpec
	Chains    []ChainSpec
}

// OwnerChain is the name of the ownership marker chain.
func (s Spec) OwnerChain() string { return product.NFTOwnerChainPrefix + s.InstallID }

func chainSpec(name string, priority int) ChainSpec {
	c := ChainSpec{Name: name, Priority: priority}
	for _, r := range []struct {
		ban, allow string
		v6         bool
	}{
		{setBan4, setAllow4, false}, {setBan4Net, setAllow4, false},
		{setBan6, setAllow6, true}, {setBan6Net, setAllow6, true},
	} {
		c.Rules = append(c.Rules, RuleSpec{
			Comment: product.NFTCommentPrefix + name + ":" + r.ban,
			IPv6:    r.v6, BanSet: r.ban, AllowSet: r.allow,
		})
	}
	return c
}

// NewSpec builds the expected structure.
func NewSpec(o Options) Spec {
	s := Spec{
		InstallID: o.InstallID,
		Priority:  o.Priority,
		Sets: []SetSpec{
			{Name: setBan4, KeyType: keyIPv4, Timeout: true},
			{Name: setBan4Net, KeyType: keyIPv4, Interval: true, Timeout: true},
			{Name: setBan6, KeyType: keyIPv6, Timeout: true},
			{Name: setBan6Net, KeyType: keyIPv6, Interval: true, Timeout: true},
			{Name: setAllow4, KeyType: keyIPv4, Interval: true},
			{Name: setAllow6, KeyType: keyIPv6, Interval: true},
		},
		Chains: []ChainSpec{chainSpec(chainInput, o.Priority)},
	}
	if o.Forward {
		s.Chains = append(s.Chains, chainSpec(chainForward, o.Priority))
	}
	return s
}

// ObservedRule is a rule read from the kernel.
type ObservedRule struct {
	Comment        string
	Signature      string
	Packets, Bytes uint64
}

// ObservedChain is a chain read from the kernel.
type ObservedChain struct {
	Name     string
	Base     bool
	Type     string
	Hook     string
	Priority int
	Policy   string
	Rules    []ObservedRule
}

// ObservedSet is a set read from the kernel.
type ObservedSet struct {
	Name     string
	KeyType  string
	Interval bool
	Timeout  bool
	// Other marks properties ipfence never sets (map, anonymous, constant...).
	Other bool
}

// Observed is the table as found.
type Observed struct {
	Exists       bool
	Dormant      bool
	Chains       []ObservedChain
	Sets         []ObservedSet
	OtherObjects []string
}

// Classify decides who the table belongs to and whether it is as expected.
func Classify(spec Spec, o Observed) (State, []string) {
	if !o.Exists {
		return Absent, nil
	}
	var foreign, drift []string
	no := func(format string, args ...any) { foreign = append(foreign, fmt.Sprintf(format, args...)) }
	fix := func(format string, args ...any) { drift = append(drift, fmt.Sprintf(format, args...)) }

	var owners []string
	seenChains := map[string]bool{}
	for _, c := range o.Chains {
		if owner, ok := strings.CutPrefix(c.Name, product.NFTOwnerChainPrefix); ok {
			owners = append(owners, owner)
			if c.Base || len(c.Rules) > 0 {
				no("ownership marker chain %s has been modified", c.Name)
			}
			continue
		}
		if c.Name != chainInput && c.Name != chainForward {
			no("unknown chain %q", c.Name)
			continue
		}
		seenChains[c.Name] = true
		if !c.Base || c.Type != "filter" || c.Hook != c.Name || c.Policy != "accept" {
			no("chain %q is not a filter/%s base chain with policy accept", c.Name, c.Name)
			continue
		}
		want := chainSpec(c.Name, spec.Priority)
		var got []string
		for _, r := range c.Rules {
			i := slices.IndexFunc(want.Rules, func(w RuleSpec) bool { return w.Comment == r.Comment })
			if i < 0 || want.Rules[i].Signature() != r.Signature {
				no("chain %q holds a rule ipfence did not write", c.Name)
				continue
			}
			got = append(got, r.Comment)
		}
		wanted := make([]string, len(want.Rules))
		for i, r := range want.Rules {
			wanted[i] = r.Comment
		}
		if !slices.Equal(got, wanted) {
			fix("chain %q is missing rules or has them out of order", c.Name)
		}
		if c.Priority != spec.Priority {
			fix("chain %q has priority %d, want %d", c.Name, c.Priority, spec.Priority)
		}
		if !slices.ContainsFunc(spec.Chains, func(w ChainSpec) bool { return w.Name == c.Name }) {
			fix("chain %q is not wanted", c.Name)
		}
	}
	for _, w := range spec.Chains {
		if !seenChains[w.Name] {
			fix("chain %q is missing", w.Name)
		}
	}

	seenSets := map[string]bool{}
	for _, s := range o.Sets {
		i := slices.IndexFunc(spec.Sets, func(w SetSpec) bool { return w.Name == s.Name })
		if i < 0 {
			no("unknown set %q", s.Name)
			continue
		}
		seenSets[s.Name] = true
		w := spec.Sets[i]
		if s.Other || s.KeyType != w.KeyType || s.Interval != w.Interval || s.Timeout != w.Timeout {
			no("set %q has an unexpected type or flags", s.Name)
		}
	}
	for _, w := range spec.Sets {
		if !seenSets[w.Name] {
			fix("set %q is missing", w.Name)
		}
	}
	for _, obj := range o.OtherObjects {
		no("unexpected object: %s", obj)
	}
	if o.Dormant {
		fix("table is dormant, so its rules are not active")
	}

	if len(owners) != 1 {
		no("table inet %s has %d ownership markers, want exactly 1", product.NFTTable, len(owners))
	}
	switch {
	case len(foreign) > 0:
		return Foreign, foreign
	case owners[0] != spec.InstallID:
		return OtherInstall, []string{"table belongs to a different ipfence installation (state directory was replaced or recreated)"}
	case len(drift) > 0:
		return Drifted, drift
	}
	return Owned, nil
}

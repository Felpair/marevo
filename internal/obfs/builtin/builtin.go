// Package builtin registers marevo's built-in obfs modules with the obfs
// registry. Import it for its side effects from each binary so config can
// select these by name:
//
//	import _ "github.com/Felpair/marevo/internal/obfs/builtin"
//
// It is the adapter layer — it maps obfs.Options (profile, direction,
// params) onto each module's own constructor — so the module packages stay
// free of any dependency on obfs or config, and a self-written module plugs
// in exactly the same way (its own RegisterModule in its own init()).
package builtin

import (
	"errors"
	"fmt"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/Felpair/marevo/internal/obfs"
	"github.com/Felpair/marevo/internal/obfs/profile"
	"github.com/Felpair/marevo/internal/obfs/shaper"
	"github.com/Felpair/marevo/internal/transport"
)

func init() {
	obfs.RegisterModule("shaper", newShaper)
}

// newShaper builds the timing shaper from the profile's IAT quantiles for
// this side's send direction (C2S on the client, S2C on the node).
// Params (all optional): max_delay_ms (int, ms), pacing ("burst" default or
// "paced"), cover_ms (int, ms; 0 = no cover packets, the default) and seed
// (uint64). Leave
// seed unset in deployment: unset = random per link; a fixed seed makes the
// timing sequence reproducible, which is for tests and ablations only.
func newShaper(o obfs.Options) (obfs.ObfsModule, error) {
	if o.Profile == nil {
		return nil, errors.New("shaper: a profile is required (set obfs.profile_file)")
	}
	iat := o.Profile.IATFor(o.Dir)
	q := iat.QuantilesMs
	if len(q) == 0 {
		dir := dirName(o.Dir)
		return nil, fmt.Errorf("shaper: profile %q has no iat.%s quantiles; the shaper needs inter-arrival data for the %s send direction",
			o.Profile.Name, dir, dir)
	}
	cfg, err := shaperConfig(o.Params)
	if err != nil {
		return nil, err
	}
	cfg.Levels = iat.Levels
	t, err := shaper.NewTemplate(q, cfg)
	if err != nil {
		return nil, err // explicit: a true nil interface on error, not a typed nil
	}
	// The node serves every client link from this one Template. Each link
	// must get its own sequence, or all clients would share one IAT rhythm —
	// itself a fingerprint. With no seed configured every link (client and
	// node) is seeded randomly; an explicit seed makes the node's links
	// base+1, base+2, ... for reproducible tests/ablation.
	if o.Dir == profile.S2C {
		return &nodeShaper{tmpl: t, base: cfg.Seed}, nil
	}
	return t, nil
}

// nodeShaper decorrelates the per-client links that share one Template on
// the node. Without a configured seed (base 0) each Wrap gets a fresh random
// seed; with one, base + a per-link counter, deterministic for tests. A
// counter (not a session index) keeps this independent of the Link hook
// signature, so it works for both UDP (WrapLink per client) and h2 links.
type nodeShaper struct {
	tmpl *shaper.Template
	base uint64
	n    atomic.Uint64
}

func (*nodeShaper) Name() string { return "shaper" }

func (s *nodeShaper) Wrap(next transport.Link) transport.Link {
	if s.base == 0 {
		return s.tmpl.WrapWithSeed(next, 0) // random per link
	}
	return s.tmpl.WrapWithSeed(next, s.base+s.n.Add(1))
}

func dirName(d profile.Dir) string {
	if d == profile.S2C {
		return "s2c"
	}
	return "c2s"
}

func shaperConfig(params map[string]string) (shaper.Config, error) {
	var cfg shaper.Config
	if v := params["max_delay_ms"]; v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil {
			return cfg, fmt.Errorf("shaper: max_delay_ms %q: %w", v, err)
		}
		cfg.MaxDelay = time.Duration(ms) * time.Millisecond
	}
	if v := params["pacing"]; v != "" {
		cfg.Pacing = v // validated by shaper.NewTemplate
	}
	if v := params["cover_ms"]; v != "" {
		ms, err := strconv.Atoi(v)
		if err != nil {
			return cfg, fmt.Errorf("shaper: cover_ms %q: %w", v, err)
		}
		cfg.Cover = time.Duration(ms) * time.Millisecond
	}
	if v := params["seed"]; v != "" {
		s, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("shaper: seed %q: %w", v, err)
		}
		cfg.Seed = s
	}
	return cfg, nil
}

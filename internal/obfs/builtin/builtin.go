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
// Params: max_delay_ms (int, ms) and seed (uint64); both optional.
func newShaper(o obfs.Options) (obfs.ObfsModule, error) {
	if o.Profile == nil {
		return nil, errors.New("shaper: a profile is required (set obfs.profile_file)")
	}
	q := o.Profile.IATFor(o.Dir).QuantilesMs
	if len(q) == 0 {
		dir := dirName(o.Dir)
		return nil, fmt.Errorf("shaper: profile %q has no iat.%s quantiles; the shaper needs inter-arrival data for the %s send direction",
			o.Profile.Name, dir, dir)
	}
	cfg, err := shaperConfig(o.Params)
	if err != nil {
		return nil, err
	}
	t, err := shaper.NewTemplate(q, cfg)
	if err != nil {
		return nil, err // explicit: a true nil interface on error, not a typed nil
	}
	// The node serves every client link from this one Template. Give each
	// link its own seed so clients don't all share one IAT rhythm, which
	// would itself be a fingerprint; the client (one link) uses the template
	// seed directly and stays deterministic for tests/ablation.
	if o.Dir == profile.S2C {
		return &nodeShaper{tmpl: t, base: cfg.Seed}, nil
	}
	return t, nil
}

// nodeShaper decorrelates the per-client links that share one Template on
// the node: each Wrap gets base + a per-link counter as its seed. A counter
// (not a session index) keeps this independent of the Link hook signature,
// so it works for both UDP (WrapLink per client) and h2 links. seed is
// never 0 here (counter starts at 1), so it never collapses to the template
// seed.
type nodeShaper struct {
	tmpl *shaper.Template
	base uint64
	n    atomic.Uint64
}

func (*nodeShaper) Name() string { return "shaper" }

func (s *nodeShaper) Wrap(next transport.Link) transport.Link {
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
	if v := params["seed"]; v != "" {
		s, err := strconv.ParseUint(v, 10, 64)
		if err != nil {
			return cfg, fmt.Errorf("shaper: seed %q: %w", v, err)
		}
		cfg.Seed = s
	}
	return cfg, nil
}

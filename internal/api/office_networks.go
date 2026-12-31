package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"net/netip"
	"sort"
	"strconv"
	"strings"
	gosync "sync"
	"sync/atomic"
	"time"

	"github.com/Busnes-app/kyidentity-server/internal/audit"
	"github.com/Busnes-app/kyidentity-server/internal/config"
	"github.com/Busnes-app/kyidentity-server/internal/crypto"
	"github.com/Busnes-app/kyidentity-server/internal/mail"
	"github.com/Busnes-app/kyidentity-server/internal/officedeny"
	"github.com/Busnes-app/kyidentity-server/internal/store"
)

// Customer office networks (docs/OFFICE-NETWORKS.md; spec
// docs/superpowers/specs/2026-12-19-org-office-networks-design.md). This part holds the
// deny list, the replica's range index, the interim staff path (§2.5), the holder's
// confirmation, sign-in evidence and the lifecycle passes. Nothing here changes a rate
// limit: matching and budgets come with the limiter work.
const (
	// officeDenyFresh is the age every fetched source must be within before a range is
	// declared or verified (§1.3).
	officeDenyFresh = 24 * time.Hour
	// officeDenyRefreshAfter is when the daily job refetches a source, early enough to keep
	// it inside officeDenyFresh.
	officeDenyRefreshAfter = 20 * time.Hour
	// officeDenyStaleAlert is the age at which system.office_denylist_stale is written,
	// once a day while it lasts.
	officeDenyStaleAlert = 72 * time.Hour

	officePollEvery    = 15 * time.Second
	officeRefreshEvery = 15 * time.Minute
	officeLapseEvery   = time.Hour

	officeRefreshLease    = "office-denylist-refresh"
	officeRefreshLeaseTTL = 10 * time.Minute
	officeLapseLease      = "office-networks-lapse"
	officeLapseLeaseTTL   = 10 * time.Minute
	// officeStaleLease is kept for a day, as the record that today's stale row was written.
	officeStaleLease    = "office-denylist-stale"
	officeStaleLeaseTTL = 24 * time.Hour

	// officeRequestRefreshWait bounds how long a declaration or confirmation waits for a
	// refresh it started; the refresh carries on in the background.
	officeRequestRefreshWait = 15 * time.Second
	officeFetchConcurrency   = 4
	// officeDenyRetryAfter is the Retry-After, in seconds, on 503 deny_list_unavailable.
	officeDenyRetryAfter = "300"
)

var errOfficeRefreshBusy = errors.New("office deny list: another replica is refreshing")

// officeNetworks is the process's office-network state. Every field read on a request is
// behind an atomic pointer, swapped whole.
type officeNetworks struct {
	store      *store.Store
	audit      *audit.Logger
	middleware *MiddlewareManager
	mail       mail.Source
	// multi is multi-tenant mode: outside it every route answers 404.
	multi bool
	// enabled is KYIDENTITY_ORG_OFFICE_NETWORKS. Off is the kill switch: ranges are kept,
	// staff may still read, suspend and remove them, and nothing else moves.
	enabled bool
	edge    []netip.Prefix
	fetcher *officedeny.Fetcher
	sources []officedeny.Source
	now     func() time.Time
	// refreshWait is officeRequestRefreshWait; tests shorten it.
	refreshWait time.Duration

	deny  atomic.Pointer[officeDeny]
	index atomic.Pointer[officeIndex]
	// skew is the database's clock minus this replica's, in nanoseconds, read on every
	// poll. Deny-list ages are database times, so they are judged on listNow, never on
	// a replica clock that may run fast or slow.
	skew atomic.Int64

	refreshMu  gosync.Mutex
	refreshing chan struct{}

	seenMu gosync.Mutex
	seen   map[string]string // range id -> the day this replica last wrote last_seen_on
}

// officeDeny is a loaded deny list and the key it was loaded at.
type officeDeny struct {
	set *officedeny.Set
	key string
}

// officeIndex is the replica's copy of the pending, lapsed and verified ranges.
type officeIndex struct {
	revision int64
	byPrefix map[netip.Prefix][]store.OfficeIndexRange
}

func newOfficeNetworks(cfg *config.Config, s *store.Store, a *audit.Logger, mm *MiddlewareManager, source mail.Source) *officeNetworks {
	o := &officeNetworks{
		store: s, audit: a, middleware: mm, mail: source,
		multi:       cfg.Tenancy == "multi",
		enabled:     cfg.Tenancy == "multi" && cfg.OrgOfficeNetworks,
		fetcher:     officedeny.NewFetcher(),
		sources:     officedeny.Sources,
		now:         func() time.Time { return time.Now().UTC() },
		refreshWait: officeRequestRefreshWait,
		seen:        map[string]string{},
	}
	// Deny source 4, our own edge: the trusted proxies and the configured load balancers.
	for _, raw := range append(append([]string{}, cfg.TrustedProxyCIDRs...), strings.Split(cfg.OfficeEdgeCIDRs, ",")...) {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			continue
		}
		if p, err := netip.ParsePrefix(raw); err == nil {
			o.edge = append(o.edge, p.Masked())
		} else if a, err := netip.ParseAddr(raw); err == nil {
			o.edge = append(o.edge, netip.PrefixFrom(a.Unmap(), a.Unmap().BitLen()))
		}
	}
	return o
}

// denyKey identifies a stored deny list: its sources' digests and fetch times.
func denyKey(name, digest string, at time.Time, b *strings.Builder) {
	b.WriteString(name)
	b.WriteByte('|')
	b.WriteString(digest)
	b.WriteByte('|')
	b.WriteString(strconv.FormatInt(at.UTC().UnixMicro(), 10))
	b.WriteByte(';')
}

// reloadDeny reads the stored list into a new Set. A failed read keeps the current one.
func (o *officeNetworks) reloadDeny() error {
	list, err := o.store.OfficeDenyList()
	if err != nil {
		return err
	}
	if err := o.readSkew(); err != nil {
		return err
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	var b strings.Builder
	for _, src := range list {
		denyKey(src.Name, src.Digest, src.FetchedAt, &b)
	}
	o.deny.Store(&officeDeny{set: officedeny.NewSet(list, o.edge), key: b.String()})
	return nil
}

// reloadIndex reads the ranges into a new index. A failed read keeps the current one.
func (o *officeNetworks) reloadIndex() error {
	ranges, rev, err := o.store.OfficeIndexRanges()
	if err != nil {
		return err
	}
	ix := &officeIndex{revision: rev, byPrefix: map[netip.Prefix][]store.OfficeIndexRange{}}
	for _, r := range ranges {
		p := r.Prefix.Masked()
		ix.byPrefix[p] = append(ix.byPrefix[p], r)
	}
	o.index.Store(ix)
	return nil
}

// readSkew measures how far the database's clock is from this replica's.
func (o *officeNetworks) readSkew() error {
	db, err := o.store.DatabaseNow()
	if err != nil {
		return err
	}
	o.skew.Store(int64(db.Sub(o.now())))
	return nil
}

// listNow is the database's time as this replica estimates it: what a deny-list fetch
// time, stamped by the database, is compared with.
func (o *officeNetworks) listNow() time.Time {
	return o.now().Add(time.Duration(o.skew.Load()))
}

// syncDeny rebuilds the loaded list only when the stored one differs from it (a source's
// digest or fetch time changed), and measures the clock skew either way. A full list is
// about 80 MiB, and the old copy stays live while the new one is built, so nothing else
// rebuilds an unchanged one.
func (o *officeNetworks) syncDeny() error {
	states, err := o.store.OfficeDenyStates()
	if err != nil {
		return err
	}
	var b strings.Builder
	for _, st := range states {
		denyKey(st.Source, st.Digest, st.FetchedAt, &b)
	}
	if d := o.deny.Load(); d != nil && d.key == b.String() {
		return o.readSkew()
	}
	return o.reloadDeny()
}

// poll reloads the deny list or the index when another replica changed them.
func (o *officeNetworks) poll() {
	if err := o.syncDeny(); err != nil {
		log.Printf("office networks: loading the deny list: %v", err)
	}
	if rev, err := o.store.OfficeNetworksRevision(); err != nil {
		log.Printf("office networks: reading the revision: %v", err)
	} else if ix := o.index.Load(); ix == nil || ix.revision != rev {
		if err := o.reloadIndex(); err != nil {
			log.Printf("office networks: loading the index: %v", err)
		}
	}
}

// lookup lists the indexed ranges containing addr: at most one per org, since an org's own
// ranges never overlap, and at most one pending or verified range across orgs.
func (o *officeNetworks) lookup(addr netip.Addr) []store.OfficeIndexRange {
	ix := o.index.Load()
	if ix == nil || !addr.IsValid() {
		return nil
	}
	addr = addr.Unmap()
	lo, hi := officedeny.MinIPv4Bits, officedeny.MaxIPv4Bits
	if addr.Is6() {
		lo, hi = officedeny.MinIPv6Bits, officedeny.MaxIPv6Bits
	}
	var out []store.OfficeIndexRange
	for bits := hi; bits >= lo; bits-- {
		out = append(out, ix.byPrefix[netip.PrefixFrom(addr, bits).Masked()]...)
	}
	return out
}

// freshCheck is the deny check for a declaration or a verification: nil unless every
// fetched source is within officeDenyFresh (store.ErrOfficeDenyUnavailable).
func (o *officeNetworks) freshCheck() store.OfficeDenyCheck {
	d := o.deny.Load()
	if d == nil || !d.set.Fresh(o.listNow(), officeDenyFresh) {
		return nil
	}
	return d.check
}

func (d *officeDeny) check(p netip.Prefix) string {
	if m, hit := d.set.Overlap(p); hit {
		return string(m.Category)
	}
	return ""
}

// ensureFresh returns freshCheck, refreshing first when the list is stale (§1.3, "a refresh
// runs first"). It waits at most refreshWait; nil means 503 deny_list_unavailable.
func (o *officeNetworks) ensureFresh(ctx context.Context) store.OfficeDenyCheck {
	if o.deny.Load() == nil {
		_ = o.reloadDeny()
	}
	if c := o.freshCheck(); c != nil {
		return c
	}
	done := o.refreshAsync()
	t := time.NewTimer(o.refreshWait)
	defer t.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-t.C:
	}
	return o.freshCheck()
}

// completeDeny reports whether every source has a stored copy, whatever its age, waiting at
// most refreshWait for a refresh it starts when one is missing.
func (o *officeNetworks) completeDeny(ctx context.Context) bool {
	missing := func() bool {
		d := o.deny.Load()
		return d == nil || len(d.set.Missing()) > 0
	}
	if o.deny.Load() == nil {
		_ = o.reloadDeny()
	}
	if !missing() {
		return true
	}
	done := o.refreshAsync()
	t := time.NewTimer(o.refreshWait)
	defer t.Stop()
	select {
	case <-done:
	case <-ctx.Done():
	case <-t.C:
	}
	return !missing()
}

// requireCompleteDeny fails closed while the deny list is incomplete: before the first
// fetch of every source has been stored, nothing can approve, unsuspend or confirm a range.
// The refusal is audited and answered 503 deny_list_unavailable with Retry-After, before
// any grant is spent or any range is read. Verified ranges are not touched: they keep
// matching on the last good list (spec §1.3).
func (o *officeNetworks) requireCompleteDeny(w http.ResponseWriter, r *http.Request, action, target string) bool {
	if o.completeDeny(r.Context()) {
		return true
	}
	o.observe(r, action, target, "denied", map[string]any{"reason": "deny_list_unavailable"})
	writeDenyUnavailable(w)
	return false
}

func writeDenyUnavailable(w http.ResponseWriter) {
	w.Header().Set("Retry-After", officeDenyRetryAfter)
	writeAPIError(w, http.StatusServiceUnavailable, "deny_list_unavailable", "The network check is unavailable. Try again later.")
}

// refreshAsync starts one refresh in the background, or joins the one running.
func (o *officeNetworks) refreshAsync() <-chan struct{} {
	o.refreshMu.Lock()
	defer o.refreshMu.Unlock()
	if o.refreshing != nil {
		return o.refreshing
	}
	done := make(chan struct{})
	o.refreshing = done
	go func() {
		defer func() {
			o.refreshMu.Lock()
			o.refreshing = nil
			o.refreshMu.Unlock()
			close(done)
		}()
		ctx, cancel := context.WithTimeout(context.Background(), officeRefreshLeaseTTL)
		defer cancel()
		for {
			err := o.refreshDeny(ctx, officeDenyRefreshAfter)
			if !errors.Is(err, errOfficeRefreshBusy) {
				// This replica's own attempt ran: done, whatever its result, so the next
				// request that finds the list stale or incomplete starts another.
				if err != nil {
					log.Printf("office networks: %v", err)
				}
				return
			}
			// Another replica holds the lease: wait for its result, and try again here
			// once the lease is free and the list is still not good (its refresh failed,
			// or it died and the lease expired).
			if !o.waitForPeer(ctx) {
				return
			}
		}
	}()
	return done
}

// officePeerPollEvery is how often a replica waiting on another's refresh re-reads the list
// and the refresh lease.
const officePeerPollEvery = time.Second

// waitForPeer waits while another replica refreshes. It returns false once the list is fresh
// and complete (the peer's result landed) or ctx ends, and true as soon as the refresh lease
// is free, by the database's clock, while the list is still stale or incomplete: the caller
// then tries its own refresh instead of waiting out ctx on a refresh that already failed.
func (o *officeNetworks) waitForPeer(ctx context.Context) (retry bool) {
	t := time.NewTicker(officePeerPollEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return false
		case <-t.C:
		}
		o.poll()
		if o.freshCheck() != nil {
			if d := o.deny.Load(); d != nil && len(d.set.Missing()) == 0 {
				return false
			}
		}
		held, err := o.store.LeaseHeld(officeRefreshLease)
		if err != nil {
			log.Printf("office networks: reading the refresh lease: %v", err)
			continue
		}
		if !held {
			return true
		}
	}
}

// refreshDeny fetches every source older than maxAge under the refresh lease, stores each
// one that parses, reloads the list and re-checks the stored ranges. A source that fails
// keeps its last good copy and its age; nothing here ever removes data.
func (o *officeNetworks) refreshDeny(ctx context.Context, maxAge time.Duration) error {
	release, ok, err := o.store.AcquireLease(officeRefreshLease, officeRefreshLeaseTTL)
	if err != nil {
		return fmt.Errorf("office deny list lease: %w", err)
	}
	if !ok {
		return errOfficeRefreshBusy
	}
	defer release()
	if err := o.syncDeny(); err != nil {
		return err
	}
	ages := o.deny.Load().set.Ages()
	now := o.listNow()
	var stale []officedeny.Source
	for _, src := range o.sources {
		if at, ok := ages[src.Name]; !ok || officedeny.Expired(now, at, maxAge) {
			stale = append(stale, src)
		}
	}
	var mu gosync.Mutex
	var failed []string
	var wg gosync.WaitGroup
	sem := make(chan struct{}, officeFetchConcurrency)
	for _, src := range stale {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			f, err := o.fetcher.Fetch(ctx, src)
			if err == nil {
				err = o.store.ReplaceOfficeDenySource(f)
			}
			if err != nil {
				log.Printf("office networks: deny source %s: %v", src.Name, err)
				mu.Lock()
				failed = append(failed, src.Name)
				mu.Unlock()
			}
		}()
	}
	wg.Wait()
	if err := o.syncDeny(); err != nil {
		return err
	}
	// Every pass, not only after a fetch: a suspension that failed, or a list another
	// replica stored, is applied on the next pass rather than after the next fetch.
	o.recheckRanges()
	if len(failed) > 0 {
		sort.Strings(failed)
		return fmt.Errorf("office deny list: %d of %d sources kept their last good copy: %s", len(failed), len(stale), strings.Join(failed, ","))
	}
	return nil
}

// recheckRanges suspends every stored range the current list now covers (§1.3).
func (o *officeNetworks) recheckRanges() {
	d := o.deny.Load()
	if d == nil {
		return
	}
	cands, err := o.store.OfficeDenyCandidates()
	if err != nil {
		log.Printf("office networks: listing ranges for the deny re-check: %v", err)
		return
	}
	for _, c := range cands {
		m, hit := d.set.Overlap(c.Prefix)
		if !hit {
			continue
		}
		pending := o.audit.Prepare("system.office_network_denylisted", "", "system", c.ID, "office_network", "", "", "success",
			map[string]any{"category": string(m.Category), "source": m.Source})
		suspended, err := o.store.Org(c.Org()).SuspendDenylistedOfficeNetwork(c.ID, pending.Row)
		if err != nil {
			log.Printf("office networks: suspending range %s: %v", c.ID, err)
			continue
		}
		if suspended {
			pending.Committed()
			o.notifyHolder(o.store.Org(c.Org()), "An office network was suspended",
				"One of your organisation's office networks now overlaps a cloud, relay or reserved range, so it was suspended. Contact support to review it.")
		}
	}
}

// staleAlert writes system.office_denylist_stale once a day while any source is older
// than officeDenyStaleAlert. The lease is the once-a-day record across replicas.
func (o *officeNetworks) staleAlert() {
	d := o.deny.Load()
	if d == nil {
		return
	}
	stale := d.set.Stale(o.listNow(), officeDenyStaleAlert)
	if len(stale) == 0 {
		return
	}
	_, ok, err := o.store.AcquireLease(officeStaleLease, officeStaleLeaseTTL)
	if err != nil || !ok {
		return
	}
	o.audit.Observe("system.office_denylist_stale", "", "system", "", "system", "", "", "success", map[string]any{"sources": stale})
}

// lapsePass applies expiry, lapse and deletion (§2.4) and retries verification of pending
// and lapsed ranges whose evidence may have completed, under one lease. A refused retry is
// audited only when its reason differs from the range's last refusal (verify_refused).
func (o *officeNetworks) lapsePass(ctx context.Context) {
	release, ok, err := o.store.AcquireLease(officeLapseLease, officeLapseLeaseTTL)
	if err != nil || !ok {
		return
	}
	defer release()
	// Mark first: a pass never counts a gap that no mark has recorded yet as service time.
	o.markService()
	// Candidates and each change read the database's clock, never this replica's.
	cands, err := o.store.OfficeLapseCandidates()
	if err != nil {
		log.Printf("office networks: lapse candidates: %v", err)
		return
	}
	for _, c := range cands {
		pending := o.audit.Prepare("system.office_network_lapsed", "", "system", c.ID, "office_network", "", "", "success", nil)
		org := o.store.Org(c.Org())
		action, err := org.ApplyOfficeLapse(c.ID, pending.Row)
		if err != nil {
			log.Printf("office networks: lapse %s: %v", c.ID, err)
			continue
		}
		if action == "" {
			continue
		}
		pending.Committed()
		switch action {
		case "system.office_network_lapsed":
			o.notifyHolder(org, "An office network lapsed",
				"No one in your organisation has signed in from one of its office networks for 30 days, so it no longer applies. Confirm it again from inside the office to restore it.")
		case "system.office_network_expired":
			o.notifyHolder(org, "An office network request expired",
				"An office network request was not completed within 14 days and has been removed.")
		}
	}
	if ctx.Err() != nil {
		return
	}
	var retry []*store.OfficeNetwork
	for _, state := range []string{store.OfficePending, store.OfficeLapsed} {
		list, err := o.store.ListAllOfficeNetworks(state)
		if err != nil {
			log.Printf("office networks: listing %s ranges: %v", state, err)
			return
		}
		retry = append(retry, list...)
	}
	if len(retry) == 0 {
		return
	}
	deny := o.ensureFresh(ctx)
	if deny == nil {
		return
	}
	for _, n := range retry {
		o.tryVerify(o.store.Org(n.Org()), n.ID, deny)
	}
}

// tryVerify verifies a range whose rule items all hold, and tells the holder. Its errors
// are logged: every caller is best effort and the lapse pass retries.
func (o *officeNetworks) tryVerify(org *store.OrgStore, id string, deny store.OfficeDenyCheck) bool {
	if deny == nil {
		return false
	}
	pending := o.audit.Prepare("system.office_network_verified", "", "system", id, "office_network", "", "", "success", nil)
	res, err := org.TryVerifyOfficeNetwork(id, deny, o.now(), pending.Row)
	if err != nil {
		var refusal *store.OfficeRefusal
		if errors.As(err, &refusal) {
			// The store committed the denied row only when the reason changed; a repeat
			// (the hourly retry of a stuck range) writes nothing.
			if res.RefusalAudited {
				pending.Committed()
			}
		} else if !errors.Is(err, store.ErrOfficeState) && !errors.Is(err, store.ErrNotFound) && !errors.Is(err, store.ErrOfficeNotEligible) {
			log.Printf("office networks: verifying %s: %v", id, err)
		}
		return false
	}
	if !res.Verified {
		return false
	}
	pending.Committed()
	_ = o.reloadIndex()
	o.notifyHolder(org, "An office network is verified",
		"One of your organisation's office networks has been verified and is now in use.")
	return true
}

// notifyHolder mails the org's account holder, best effort: a notice never blocks a change
// and its failure is only logged, without the address.
func (o *officeNetworks) notifyHolder(org *store.OrgStore, subject, body string) {
	if o.mail == nil {
		return
	}
	holder, to, err := org.OfficeHolderEmail()
	if err != nil || to == "" {
		return
	}
	settings, err := o.mail()
	if err != nil || settings == nil {
		return
	}
	if err := settings.To(holder).Send(mail.Notice, to, subject, body); err != nil {
		log.Printf("office networks: holder notice not sent: %s", mail.SafeError(err))
	}
}

// markService records that the switch is on (store.MarkOfficeService), so the lapse rules
// count only time it was on. A mark that finds a gap (the switch was off, or no server ran)
// records it as a pause and writes system.office_networks_resumed with it. A failed mark
// is only logged: the next one covers the same gap, and a gap never credited only lapses
// ranges sooner.
func (o *officeNetworks) markService() {
	pending := o.audit.Prepare("system.office_networks_resumed", "", "system", "", "office_networks", "", "", "success", nil)
	mark, err := o.store.MarkOfficeService(pending.Row)
	if err != nil {
		log.Printf("office networks: marking service: %v", err)
		return
	}
	if mark.Paused {
		pending.Committed()
	}
}

// run is the office-network background work, multi-tenant only: the poll, the daily deny
// refresh with its stale row, and, while the switch is on, the service mark and the lapse
// pass. The refresher runs with the switch off so the list is current when it is turned on;
// the lapse pass does not, since no sign-in records last_seen_on then, and the time the
// switch is off does not count toward a lapse (markService).
func (o *officeNetworks) run(ctx context.Context) {
	if !o.multi {
		return
	}
	if o.enabled {
		// Before anything else, so the first lapse pass after the switch is turned on
		// already excludes the time it was off.
		o.markService()
	}
	mark := time.NewTicker(store.OfficeServiceMarkEvery)
	defer mark.Stop()
	// No deny data ships in the binary: the list is the runtime fetch and its last good copy
	// in the database. The first refresh starts at once, in the background, so a start
	// never waits on the network; until every source has a copy, approvals and holder
	// confirmations answer 503 deny_list_unavailable (requireCompleteDeny).
	o.poll()
	poll, refresh, lapse := time.NewTicker(officePollEvery), time.NewTicker(officeRefreshEvery), time.NewTicker(officeLapseEvery)
	defer poll.Stop()
	defer refresh.Stop()
	defer lapse.Stop()
	daily := func() {
		rctx, cancel := context.WithTimeout(ctx, officeRefreshLeaseTTL)
		defer cancel()
		if err := o.refreshDeny(rctx, officeDenyRefreshAfter); err != nil && !errors.Is(err, errOfficeRefreshBusy) {
			log.Printf("office networks: %v", err)
		}
		o.staleAlert()
	}
	go daily()
	for {
		select {
		case <-ctx.Done():
			return
		case <-poll.C:
			o.poll()
		case <-refresh.C:
			daily()
		case <-mark.C:
			if o.enabled {
				o.markService()
			}
		case <-lapse.C:
			if o.enabled {
				o.lapsePass(ctx)
			}
		}
	}
}

// signIn decides what a new session records for an office network (§2.2 item 3, §2.4):
// evidence for a pending or lapsed range of the user's own org, only after a real second
// factor, and last_seen_on for a verified one at most once a day per replica. The address
// is matched here in memory and never stored.
func (o *officeNetworks) signIn(r *http.Request, user *store.User, evidence store.AuthenticationEvidence) *store.OfficeSignIn {
	if o == nil || !o.enabled || user == nil {
		return nil
	}
	switch evidence.FactorMethod {
	case "totp", "push", "webauthn":
	default:
		return nil
	}
	addr, err := netip.ParseAddr(o.middleware.ClientIP(r))
	if err != nil {
		return nil
	}
	org := user.Org().String()
	day := o.now().Format(time.DateOnly)
	for _, rg := range o.lookup(addr) {
		if rg.OrgID != org {
			continue
		}
		switch rg.State {
		case store.OfficePending, store.OfficeLapsed:
			return &store.OfficeSignIn{EvidenceFor: rg.ID, Day: day}
		case store.OfficeVerified:
			o.seenMu.Lock()
			last := o.seen[rg.ID]
			o.seenMu.Unlock()
			if last == day {
				return nil
			}
			return &store.OfficeSignIn{SeenFor: rg.ID, Day: day}
		}
	}
	return nil
}

// signedIn runs after the session committed: it notes last_seen_on for the day and tries
// to verify a range the sign-in added evidence to, without refreshing the deny list (a
// stale list leaves it to the lapse pass).
func (o *officeNetworks) signedIn(user *store.User, sess *store.Session) {
	if o == nil || sess == nil || sess.Office == nil || sess.Enrollment.Restricted || sess.Enrollment.ExportOnly {
		return // a restricted session recorded nothing (store.CreateSession)
	}
	rec := sess.Office
	if rec.SeenFor != "" {
		o.seenMu.Lock()
		o.seen[rec.SeenFor] = rec.Day
		if len(o.seen) > 100_000 {
			o.seen = map[string]string{rec.SeenFor: rec.Day}
		}
		o.seenMu.Unlock()
	}
	if rec.EvidenceFor != "" {
		o.tryVerify(o.store.Org(user.Org()), rec.EvidenceFor, o.freshCheck())
	}
}

// --- HTTP ---

// officeGate answers 404 unless the install is multi-tenant with the switch on, as for a
// route it does not have. With KYIDENTITY_ORG_OFFICE_NETWORKS off every office route
// answers 404, except staff suspend and remove (officeGateExisting).
func (o *officeNetworks) officeGate(w http.ResponseWriter) bool {
	if !o.multi || !o.enabled {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return false
	}
	return true
}

// officeGateExisting is the one exception to the switch: staff may still suspend or remove
// a range stored while it was on, so turning it off never strands one. Neither route can
// create or advance a range, and both answer 404 for a range that does not exist.
func (o *officeNetworks) officeGateExisting(w http.ResponseWriter) bool {
	if !o.multi {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return false
	}
	return true
}

// staffOnly is the interim path's own authorization, on top of the route table's: the
// caller must be an administrator of the install's staff org, and, when customer is set,
// the org selected with X-Ky-Org must be a customer org. A customer org's own
// administrator, or anyone else, gets 403 whatever org they name. The route table
// (orgRoute, permAdmin, step-up on every write) already refuses a caller outside the staff
// org before any grant is spent (staffOrgRequest); this repeats the rule in the handler so
// the interim path never rests on the route class alone.
func (o *officeNetworks) staffOnly(w http.ResponseWriter, r *http.Request, action string, customer bool) bool {
	user := GetUserFromContext(r.Context())
	if user == nil {
		writeForbidden(w)
		return false
	}
	staff, err := o.store.IsStaffOrg(user.Org())
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return false
	}
	if !staff || user.Role != "admin" || !accessFromContext(r.Context()).Admin {
		o.audit.Observe(action, user.ID, "", r.PathValue("id"), "office_network", o.middleware.ClientIP(r), r.UserAgent(), "denied", map[string]any{"reason": "not_staff"})
		writeForbidden(w)
		return false
	}
	if customer && (staffStepUpOrg(r) == "" || !staffCustomerOrg(r)) {
		o.observe(r, action, r.PathValue("id"), "denied", map[string]any{"reason": "customer_org_required"})
		writeAPIError(w, http.StatusBadRequest, "customer_org_required", "Select the customer organisation this range belongs to.")
		return false
	}
	return true
}

// observe writes a refusal in the selected org's log (staff routes) or the actor's.
func (o *officeNetworks) observe(r *http.Request, action, target, outcome string, details map[string]any) {
	user := GetUserFromContext(r.Context())
	ip := o.middleware.ClientIP(r)
	if staffStepUpOrg(r) == "" {
		o.audit.Observe(action, user.ID, "", target, "office_network", ip, r.UserAgent(), outcome, details)
		return
	}
	pending := o.audit.Prepare(action, user.ID, "", target, "office_network", ip, r.UserAgent(), outcome, details)
	if err := orgStore(r).RecordAudit(pending.Row); err != nil {
		log.Printf("audit %s not persisted: %v", action, err)
		return
	}
	pending.Committed()
}

// officeError maps a store error to its answer and audits the refusal. It reports whether
// err was one.
func (o *officeNetworks) officeError(w http.ResponseWriter, r *http.Request, action, target string, err error) {
	var refusal *store.OfficeRefusal
	reason, status, code, msg := "", http.StatusInternalServerError, "internal_error", ""
	switch {
	case errors.As(err, &refusal):
		reason, status, code = refusal.Reason, http.StatusConflict, "range_refused"
		msg = officeRefusalText(refusal.Reason)
		if refusal.Reason == store.OfficeRefusedLabel || refusal.Reason == "support_ref" || refusal.Reason == "attestation_required" {
			status, code = http.StatusBadRequest, "invalid_request"
		}
	case errors.Is(err, store.ErrOfficeDenyUnavailable):
		o.observe(r, action, target, "denied", map[string]any{"reason": "deny_list_unavailable"})
		writeDenyUnavailable(w)
		return
	case errors.Is(err, store.ErrOfficeNotEligible):
		reason, status, code, msg = "not_eligible", http.StatusConflict, "not_eligible", "Office networks need an active Business organisation whose account holder has a second factor."
	case errors.Is(err, store.ErrRequesterNotEligible):
		reason, status, code, msg = "requester_not_eligible", http.StatusForbidden, "requester_not_eligible", "You need a passkey of your own, signed in with, and an administrator role, both at least 72 hours old."
	case errors.Is(err, store.ErrApproverNotEligible):
		reason, status, code, msg = "approver_not_eligible", http.StatusForbidden, "approver_not_eligible", "You need a passkey of your own, signed in with, and an administrator role, both at least 72 hours old."
	case errors.Is(err, store.ErrOfficeSecondApprover):
		reason, status, code, msg = "second_approver_required", http.StatusConflict, "second_approver_required", "Another staff administrator must approve this range."
	case errors.Is(err, store.ErrOfficeState):
		reason, status, code, msg = "state", http.StatusConflict, "office_network_state", "This range cannot change that way now."
	case errors.Is(err, store.ErrNotFound):
		reason, status, code = "not_found", http.StatusNotFound, "not_found"
	case errors.Is(err, store.ErrOfficeNotInside), errors.Is(err, store.ErrOfficeNotHolder):
		// One answer whether the range exists, is another org's, or the caller is outside.
		reason, status, code, msg = "not_inside_network", http.StatusConflict, "not_inside_network", "Confirm this from a device inside the office network."
	case errors.Is(err, store.ErrOfficeStepUp):
		reason, status, code, msg = "step_up_required", http.StatusForbidden, "step_up_required", "Confirm with your password and a second factor."
	default:
		var input store.InputError
		if errors.As(err, &input) {
			o.observe(r, action, target, "denied", map[string]any{"reason": "invalid_request"})
			writeInputError(w, "invalid_request", err)
			return
		}
		log.Printf("office networks: %s: %v", action, err)
		o.observe(r, action, target, "failure", map[string]any{"reason": "internal_error"})
		writeAPIError(w, status, code, "")
		return
	}
	o.observe(r, action, target, "denied", map[string]any{"reason": reason})
	writeAPIError(w, status, code, msg)
}

// officeRefusalText is the §5.1 copy for a refused range. An overlap with another org is
// "unavailable" and never names it.
func officeRefusalText(reason string) string {
	switch reason {
	case officedeny.ReasonTooBroad:
		return "That range is too broad: use an IPv4 /24 or narrower, or an IPv6 /48 or narrower."
	case officedeny.ReasonTooNarrow:
		return "That range is too narrow: IPv6 ranges stop at /64."
	case officedeny.ReasonInvalid:
		return "That is not a valid network range."
	case string(officedeny.NotPublic):
		return "That range is not a public office network."
	case string(officedeny.Cloud):
		return "That range belongs to a cloud or hosting provider."
	case string(officedeny.Relay):
		return "That range belongs to an anonymising relay."
	case string(officedeny.Proxy):
		return "That range belongs to this service's own network."
	case store.OfficeRefusedUnavailable:
		return "That range is unavailable."
	case store.OfficeRefusedDuplicate:
		return "That range overlaps one of this organisation's ranges."
	case store.OfficeRefusedLimit:
		return "This organisation has reached its office network limit."
	case store.OfficeRefusedLabel:
		return "The label must be 1 to 48 characters with no control characters."
	case "support_ref":
		return "The support reference must be a short ticket reference."
	case "attestation_required":
		return "Confirm that you control this network."
	}
	return "That range cannot be used."
}

func decodeOffice(w http.ResponseWriter, r *http.Request, v any) bool {
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		writeAPIError(w, http.StatusBadRequest, "invalid_request", "")
		return false
	}
	return true
}

// List is staff reading the selected org's ranges and limits (GET /api/admin/office-networks).
func (o *officeNetworks) List(w http.ResponseWriter, r *http.Request) {
	if !o.officeGate(w) || !o.staffOnly(w, r, "staff.office_networks_listed", true) {
		return
	}
	list, err := orgStore(r).ListOfficeNetworks()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	budget, err := orgStore(r).OfficeBudget()
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	if list == nil {
		list = []*store.OfficeNetwork{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": list, "budget": budget, "enabled": o.enabled, "denyList": o.denyStatus()})
}

// denyStatus is the list's state for staff: whether declarations are possible (fresh),
// whether approvals and confirmations are (complete), and the sources past their age, never
// their content.
func (o *officeNetworks) denyStatus() map[string]any {
	d := o.deny.Load()
	if d == nil {
		_ = o.reloadDeny()
		d = o.deny.Load()
	}
	var set *officedeny.Set
	if d != nil {
		set = d.set
	}
	stale := set.Stale(o.listNow(), officeDenyFresh)
	if stale == nil {
		stale = []string{}
	}
	// complete is false until every source's first fetch is stored: approvals and holder
	// confirmations wait for it.
	return map[string]any{"fresh": len(stale) == 0, "complete": len(set.Missing()) == 0, "stale": stale}
}

// Request is a staff administrator entering an interim range on the account holder's
// request (§2.5 step 2; POST /api/admin/office-networks, step-up).
func (o *officeNetworks) Request(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_network_requested"
	if !o.officeGate(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	var req struct {
		Prefix     string `json:"prefix"`
		Label      string `json:"label"`
		SupportRef string `json:"supportRef"`
	}
	if !decodeOffice(w, r, &req) {
		return
	}
	p, err := officedeny.ParseRange(req.Prefix)
	if err != nil {
		reason := officedeny.ReasonOf(err)
		o.observe(r, action, "", "denied", map[string]any{"reason": reason})
		writeAPIError(w, http.StatusBadRequest, "range_refused", officeRefusalText(reason))
		return
	}
	user := GetUserFromContext(r.Context())
	deny := o.ensureFresh(r.Context())
	pending := o.audit.Prepare(action, user.ID, "", "", "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	n, err := orgStore(r).StaffRequestOfficeNetwork(store.OfficeNetworkInput{Prefix: p, Label: req.Label, SupportRef: req.SupportRef, StaffActor: user.ID}, deny, pending.Row)
	if err != nil {
		o.officeError(w, r, action, "", err)
		return
	}
	pending.Committed()
	_ = o.reloadIndex()
	o.notifyHolder(orgStore(r), "Confirm your office network",
		"Support has entered an office network for your organisation at your request. Sign in from a device inside that office and confirm it in Settings within 14 days.")
	writeJSON(w, http.StatusOK, map[string]any{"network": n})
}

// Approve is the second staff administrator approving an interim range (§2.5 step 3).
func (o *officeNetworks) Approve(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_network_approved"
	if !o.officeGate(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	id, user := r.PathValue("id"), GetUserFromContext(r.Context())
	if !o.requireCompleteDeny(w, r, action, id) {
		return
	}
	pending := o.audit.Prepare(action, user.ID, "", id, "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).StaffApproveOfficeNetwork(id, user.ID, pending.Row); err != nil {
		o.officeError(w, r, action, id, err)
		return
	}
	pending.Committed()
	verified := o.tryVerify(orgStore(r), id, o.ensureFresh(r.Context()))
	writeJSON(w, http.StatusOK, map[string]any{"approved": true, "verified": verified})
}

// Suspend is staff suspending a range (§5.3), with a short reason code or ticket reference.
func (o *officeNetworks) Suspend(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_network_suspended"
	if !o.officeGateExisting(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	var req struct {
		Reason string `json:"reason"`
	}
	if !decodeOffice(w, r, &req) {
		return
	}
	id, user := r.PathValue("id"), GetUserFromContext(r.Context())
	pending := o.audit.Prepare(action, user.ID, "", id, "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).SuspendOfficeNetwork(id, user.ID, req.Reason, pending.Row); err != nil {
		o.officeError(w, r, action, id, err)
		return
	}
	pending.Committed()
	_ = o.reloadIndex()
	o.notifyHolder(orgStore(r), "An office network was suspended",
		"Support suspended one of your organisation's office networks. Contact support to review it.")
	writeJSON(w, http.StatusOK, map[string]any{"suspended": true})
}

// Unsuspend lifts a suspension: pending again with a fresh window, or lapsed until the
// holder confirms it again from inside.
func (o *officeNetworks) Unsuspend(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_network_unsuspended"
	if !o.officeGate(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	id, user := r.PathValue("id"), GetUserFromContext(r.Context())
	if !o.requireCompleteDeny(w, r, action, id) {
		return
	}
	// The list the deny pass applies, fresh or not: a range it covers would be suspended
	// again on the next pass.
	var deny store.OfficeDenyCheck
	if d := o.deny.Load(); d != nil {
		deny = d.check
	}
	pending := o.audit.Prepare(action, user.ID, "", id, "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).UnsuspendOfficeNetwork(id, deny, o.now(), pending.Row); err != nil {
		var refusal *store.OfficeRefusal
		if errors.As(err, &refusal) && refusal.Reason == store.OfficeRefusedUnavailable {
			// A range suspended while pending would come back overlapping another org's
			// pending or verified range; it stays suspended. Never name the other org.
			o.observe(r, action, id, "denied", map[string]any{"reason": refusal.Reason})
			writeAPIError(w, http.StatusConflict, "range_refused", "This range now overlaps another organisation's office network, so it stays suspended. Remove it, or remove or narrow the other range first.")
			return
		}
		if errors.As(err, &refusal) {
			o.observe(r, action, id, "denied", map[string]any{"reason": refusal.Reason})
			writeAPIError(w, http.StatusConflict, "range_denylisted", officeRefusalText(refusal.Reason)+" It stays suspended while the network list covers it.")
			return
		}
		o.officeError(w, r, action, id, err)
		return
	}
	pending.Committed()
	_ = o.reloadIndex()
	writeJSON(w, http.StatusOK, map[string]any{"unsuspended": true})
}

// Remove deletes a range; its audit history stays.
func (o *officeNetworks) Remove(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_network_removed"
	if !o.officeGateExisting(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	id, user := r.PathValue("id"), GetUserFromContext(r.Context())
	pending := o.audit.Prepare(action, user.ID, "", id, "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).RemoveOfficeNetwork(id, pending.Row); err != nil {
		o.officeError(w, r, action, id, err)
		return
	}
	pending.Committed()
	_ = o.reloadIndex()
	writeJSON(w, http.StatusOK, map[string]any{"removed": true})
}

// Limits sets the selected org's platform overrides (§5.3): the budget ceiling and the
// range count. A null or absent field clears its override.
func (o *officeNetworks) Limits(w http.ResponseWriter, r *http.Request) {
	const action = "staff.office_budget_ceiling_changed"
	if !o.officeGate(w) || !o.staffOnly(w, r, action, true) {
		return
	}
	var req struct {
		Ceiling   *int64 `json:"ceiling"`
		MaxRanges *int   `json:"maxRanges"`
	}
	if !decodeOffice(w, r, &req) {
		return
	}
	user := GetUserFromContext(r.Context())
	org := orgStore(r).ID().String()
	pending := o.audit.Prepare(action, user.ID, "", org, "org", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	if err := orgStore(r).SetOfficeLimits(req.Ceiling, req.MaxRanges, pending.Row); err != nil {
		o.officeError(w, r, action, org, err)
		return
	}
	pending.Committed()
	_ = o.reloadIndex()
	budget, err := orgStore(r).OfficeBudget()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"budget": budget})
}

// Report lists ranges across orgs for platform operators (§5.3): suspended (contested or
// deny-listed) and pending ones. Prefixes go to operators only.
func (o *officeNetworks) Report(w http.ResponseWriter, r *http.Request) {
	if !o.officeGate(w) || !o.staffOnly(w, r, "staff.office_networks_report", false) {
		return
	}
	out := map[string]any{"denyList": o.denyStatus()}
	for _, state := range []string{store.OfficeSuspended, store.OfficePending, store.OfficeLapsed} {
		list, err := o.store.ListAllOfficeNetworks(state)
		if err != nil {
			writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
			return
		}
		if list == nil {
			list = []*store.OfficeNetwork{}
		}
		out[state] = list
	}
	writeJSON(w, http.StatusOK, out)
}

// HolderList is the account holder reading the org's ranges (GET /api/user/office-networks).
// Anyone else gets 404, as for a route the install does not have.
func (o *officeNetworks) HolderList(w http.ResponseWriter, r *http.Request) {
	if !o.officeGate(w) {
		return
	}
	user := GetUserFromContext(r.Context())
	org := o.store.Org(user.Org())
	holder, err := org.OfficeHolder(user.ID)
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	if !holder {
		writeAPIError(w, http.StatusNotFound, "not_found", "")
		return
	}
	list, err := org.ListOfficeNetworks()
	if err != nil {
		writeAPIError(w, http.StatusInternalServerError, "internal_error", "")
		return
	}
	if list == nil {
		list = []*store.OfficeNetwork{}
	}
	// The holder sees their own ranges but never another staff member's identity.
	for _, n := range list {
		if n.Request != nil {
			n.Request = &store.OfficeNetworkRequest{SupportRef: n.Request.SupportRef, HolderConfirmedAt: n.Request.HolderConfirmedAt}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": list, "enabled": o.enabled, "denyList": map[string]any{"fresh": o.freshCheck() != nil}})
}

// HolderConfirm is the account holder attesting and confirming a range from inside it
// (§2.5 step 4; POST /api/user/office-networks/{id}/confirm). It spends a step-up grant
// that proved a real second factor, in the same transaction, then tries to verify. A range
// that does not exist, is another org's, or does not hold the caller's address answers
// 409 not_inside_network alike.
func (o *officeNetworks) HolderConfirm(w http.ResponseWriter, r *http.Request) {
	const action = "org.office_network_holder_confirmed"
	if !o.officeGate(w) {
		return
	}
	var req struct {
		Attest bool `json:"attest"`
	}
	if !decodeOffice(w, r, &req) {
		return
	}
	user, sess := GetUserFromContext(r.Context()), GetSessionFromContext(r.Context())
	id := r.PathValue("id")
	raw := r.Header.Get(StepUpHeader)
	if raw == "" {
		writeAPIError(w, http.StatusForbidden, "step_up_required", "Confirm with your password and a second factor.")
		return
	}
	// Checked before the grant is spent, so a refusal here costs the holder nothing.
	if !o.requireCompleteDeny(w, r, action, id) {
		return
	}
	from, _ := netip.ParseAddr(o.middleware.ClientIP(r))
	org := o.store.Org(user.Org())
	pending := o.audit.Prepare(action, user.ID, "", id, "office_network", o.middleware.ClientIP(r), r.UserAgent(), "success", nil)
	err := org.HolderConfirmOfficeNetwork(store.OfficeConfirmation{NetworkID: id, HolderID: user.ID, SessionID: sess.ID, GrantHash: crypto.HashSHA256(raw),
		Operation: stepUpBoundOperation(r.Method+" "+r.URL.Path, ""), From: from, Attest: req.Attest}, pending.Row)
	if err != nil {
		o.officeError(w, r, action, id, err)
		return
	}
	pending.Committed()
	verified := o.tryVerify(org, id, o.ensureFresh(r.Context()))
	n, err := org.OfficeNetwork(id)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "verified": verified})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"confirmed": true, "verified": verified, "evidence": n.Evidence, "state": n.State})
}

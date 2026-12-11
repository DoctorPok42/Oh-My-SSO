package service_test

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"slices"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/require"

	"sso.internal/sso/internal/core/audit"
	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/core/service"
	localdev "sso.internal/sso/internal/keymanager/local_dev"
	"sso.internal/sso/internal/storage/memstore"
)

// The Standard Webhooks reference vector (svix and standard-webhooks
// libraries): a receiver using them accepts our signatures.
func TestSignWebhook_StandardWebhooksVector(t *testing.T) {
	sig, err := service.SignWebhook("whsec_MfKQ9r8GKYqrTwjUPD8ILPZIo2LaLaSw", "msg_p5jXN8AQM9LWM0D4loKWxJek", 1614265330,
		[]byte(`{"test": 2432232314}`))
	require.NoError(t, err)
	require.Equal(t, "v1,g0hM9SsE+OTPJTGt/tmIKtSyZlE3uFJELVlNIOLJ1OE=", sig)

	_, err = service.SignWebhook("whsec_not base64!", "id", 1, nil)
	require.Error(t, err)
}

// fakeWebhooks is the webhook repository in memory.
type fakeWebhooks struct {
	mu     sync.Mutex
	hooks  map[string]*domain.Webhook
	ds     map[string]*domain.WebhookDelivery
	locked map[string]time.Time
}

func newFakeWebhooks() *fakeWebhooks {
	return &fakeWebhooks{hooks: map[string]*domain.Webhook{}, ds: map[string]*domain.WebhookDelivery{}, locked: map[string]time.Time{}}
}

func (f *fakeWebhooks) Create(_ context.Context, w *domain.Webhook) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := *w
	f.hooks[w.ID] = &c
	return nil
}

func (f *fakeWebhooks) Get(_ context.Context, id string) (*domain.Webhook, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	w, ok := f.hooks[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	c := *w
	return &c, nil
}

func (f *fakeWebhooks) ListByRealm(_ context.Context, realmID string) ([]*domain.Webhook, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []*domain.Webhook
	for _, w := range f.hooks {
		if w.RealmID == realmID {
			c := *w
			out = append(out, &c)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out, nil
}

func (f *fakeWebhooks) Update(_ context.Context, w *domain.Webhook) (*domain.Webhook, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if _, ok := f.hooks[w.ID]; !ok {
		return nil, repository.ErrNotFound
	}
	c := *w
	f.hooks[w.ID] = &c
	return w, nil
}

func (f *fakeWebhooks) Delete(_ context.Context, id string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.hooks, id)
	for k, d := range f.ds {
		if d.WebhookID == id {
			delete(f.ds, k)
		}
	}
	return nil
}

func (f *fakeWebhooks) Enqueue(_ context.Context, ds []*domain.WebhookDelivery) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range ds {
		c := *d
		f.ds[d.ID] = &c
	}
	return nil
}

func (f *fakeWebhooks) Claim(_ context.Context, now time.Time, lease time.Duration) (*domain.WebhookDelivery, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var due []*domain.WebhookDelivery
	for _, d := range f.ds {
		if d.Status == domain.WebhookPending && !d.NextAttemptAt.After(now) && !f.locked[d.ID].After(now) {
			due = append(due, d)
		}
	}
	if len(due) == 0 {
		return nil, repository.ErrNotFound
	}
	sort.Slice(due, func(i, j int) bool { return due[i].NextAttemptAt.Before(due[j].NextAttemptAt) })
	d := due[0]
	d.Attempts++
	f.locked[d.ID] = now.Add(lease)
	c := *d
	return &c, nil
}

func (f *fakeWebhooks) end(id string, mod func(*domain.WebhookDelivery)) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.ds[id]
	if !ok {
		return repository.ErrNotFound
	}
	mod(d)
	delete(f.locked, id)
	return nil
}

func (f *fakeWebhooks) Delivered(_ context.Context, id string, status int, at time.Time) error {
	return f.end(id, func(d *domain.WebhookDelivery) {
		d.Status, d.ResponseStatus, d.LastError, d.DeliveredAt = domain.WebhookDelivered, status, "", &at
	})
}

func (f *fakeWebhooks) Retry(_ context.Context, id string, next time.Time, status int, lastError string) error {
	return f.end(id, func(d *domain.WebhookDelivery) {
		d.NextAttemptAt, d.ResponseStatus, d.LastError = next, status, lastError
	})
}

func (f *fakeWebhooks) Postpone(_ context.Context, webhookID string, next, now time.Time) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, d := range f.ds {
		if d.WebhookID == webhookID && d.Status == domain.WebhookPending && d.NextAttemptAt.Before(next) && !f.locked[d.ID].After(now) {
			d.NextAttemptAt = next
		}
	}
	return nil
}

func (f *fakeWebhooks) Fail(_ context.Context, id string, status int, lastError string) error {
	return f.end(id, func(d *domain.WebhookDelivery) {
		d.Status, d.ResponseStatus, d.LastError = domain.WebhookFailed, status, lastError
	})
}

func (f *fakeWebhooks) Requeue(_ context.Context, id string, now, deadline time.Time) (bool, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.ds[id]
	if !ok || d.Status == domain.WebhookDelivered || f.locked[id].After(now) {
		return false, nil
	}
	d.Status, d.Attempts, d.NextAttemptAt, d.Deadline = domain.WebhookPending, 0, now, deadline
	return true, nil
}

func (f *fakeWebhooks) GetDelivery(_ context.Context, id string) (*domain.WebhookDelivery, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	d, ok := f.ds[id]
	if !ok {
		return nil, repository.ErrNotFound
	}
	c := *d
	return &c, nil
}

func (f *fakeWebhooks) ListDeliveries(_ context.Context, webhookID string, p repository.Page) ([]*domain.WebhookDelivery, int, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var all []*domain.WebhookDelivery
	for _, d := range f.ds {
		if d.WebhookID == webhookID {
			c := *d
			all = append(all, &c)
		}
	}
	sort.Slice(all, func(i, j int) bool { return all[i].CreatedAt.After(all[j].CreatedAt) })
	end := min(p.Offset+p.Limit, len(all))
	if p.Offset >= len(all) {
		return nil, len(all), nil
	}
	return all[p.Offset:end], len(all), nil
}

// byHook: the deliveries of a webhook.
func (f *fakeWebhooks) byHook(id string) []*domain.WebhookDelivery {
	out, _, _ := f.ListDeliveries(context.Background(), id, repository.Page{Limit: 1000})
	return out
}

// entryLog is an audit log in memory that keeps the entries it writes.
type entryLog struct {
	fakeAuditRepo
	mu   sync.Mutex
	byID map[string]*domain.AuditLog
}

func (l *entryLog) Create(_ context.Context, p repository.CreateAuditLogParams) (*domain.AuditLog, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	e := &domain.AuditLog{ID: uuid.NewString(), RealmID: p.RealmID, UserID: p.UserID, ActorType: p.ActorType,
		TargetUserID: p.TargetUserID, Action: p.Action, Timestamp: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC),
		Status: p.Status, Level: p.Level, Details: p.Details}
	l.byID[e.ID] = e
	return e, nil
}

func (l *entryLog) GetByID(_ context.Context, id string) (*domain.AuditLog, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if e, ok := l.byID[id]; ok {
		return e, nil
	}
	return nil, repository.ErrNotFound
}

type namedUsers map[string]string

func (u namedUsers) UsersByIDs(_ context.Context, ids []string) ([]*domain.User, error) {
	var out []*domain.User
	for _, id := range ids {
		if name, ok := u[id]; ok {
			out = append(out, &domain.User{ID: id, Username: name})
		}
	}
	return out, nil
}

// namedRealms: every realm is called "acme", unless name says otherwise.
type namedRealms struct {
	repository.RealmRepository
	name string
}

func (n *namedRealms) GetByID(_ context.Context, id string) (*domain.Realm, error) {
	return &domain.Realm{ID: id, Name: cmp.Or(n.name, "acme")}, nil
}

// post is one request the fake endpoint received.
type post struct {
	url     string
	headers map[string]string
	body    []byte
}

type fakeEndpoint struct {
	mu     sync.Mutex
	posts  []post
	status int
	down   string // this URL answers 503 whatever status says
	refuse string // a post of this type answers 400 (a strict receiver)
}

func (e *fakeEndpoint) PostWebhook(_ context.Context, url string, headers map[string]string, body []byte) (int, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.posts = append(e.posts, post{url, headers, body})
	status := e.status
	if url == e.down {
		status = 503
	}
	if e.refuse != "" && strings.Contains(string(body), `"type":"`+e.refuse+`"`) {
		status = 400
	}
	if status/100 != 2 {
		return status, errors.New("endpoint answered an error")
	}
	return status, nil
}

// postsTo counts the posts the endpoint got at url.
func (e *fakeEndpoint) postsTo(url string) int {
	e.mu.Lock()
	defer e.mu.Unlock()
	n := 0
	for _, p := range e.posts {
		if p.url == url {
			n++
		}
	}
	return n
}

type webhookFixture struct {
	now      time.Time
	repo     *fakeWebhooks
	entries  *entryLog
	audit    repository.AuditLogRepository // what the services write through
	svc      *service.WebhookService
	admin    *service.AdminService
	endpoint *fakeEndpoint
	settings *memSettings // the realm's language and image
	realms   *namedRealms
}

func newWebhookFixture() *webhookFixture {
	f := &webhookFixture{now: time.Date(2026, 12, 8, 9, 0, 0, 0, time.UTC), repo: newFakeWebhooks(),
		entries: &entryLog{byID: map[string]*domain.AuditLog{}}, endpoint: &fakeEndpoint{status: 204},
		realms:   &namedRealms{},
		settings: &memSettings{s: &domain.InstanceSettings{DefaultLocale: "fr", WebhookImageURL: "https://acme.example/logo.png"}}}
	now := func() time.Time { return f.now }
	f.svc = service.NewWebhookService(service.WebhookDeps{Webhooks: f.repo, Audit: f.entries,
		Users:    namedUsers{"u-alice": "alice", "u-root": "root"},
		Envelope: service.NewEnvelopeService(memstore.NewSigningKeys(nil), localdev.New("test"), "local_dev"), Now: now,
		Realms: f.realms, Settings: f.settings})
	f.audit = service.BatchedAuditLog(service.WebhookAuditLog(f.entries, f.svc)) // as in app.Core
	f.admin = service.NewAdminService(service.AdminDeps{Tx: repository.NoTransaction{}, Audit: f.audit, Webhooks: f.svc, Now: now})
	return f
}

var root = service.AdminActor{UserID: "u-root", Username: "root"}

func (f *webhookFixture) create(t *testing.T, realmID string, in service.WebhookInput) service.WebhookView {
	t.Helper()
	v, err := f.admin.CreateWebhook(context.Background(), root, &domain.Realm{ID: realmID}, in)
	require.NoError(t, err)
	return v
}

func ptr[T any](v T) *T { return &v }

func TestWebhooks_QueueSignAndDeliver(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	failed := f.create(t, realmA, service.WebhookInput{URL: ptr("https://siem.example/hook"), Events: &[]string{audit.AuthLoginFailed}})
	require.Regexp(t, `^whsec_`, failed.Secret, "the secret is shown once, at creation")
	all := f.create(t, realmA, service.WebhookInput{URL: ptr("https://all.example/hook")})
	require.Empty(t, all.Events, "no events: every action")
	off := f.create(t, realmA, service.WebhookInput{URL: ptr("https://off.example/hook"), Enabled: ptr(false)})
	other := f.create(t, "realm-b", service.WebhookInput{URL: ptr("https://b.example/hook")})
	// Creating them wrote entries: "all" got its own webhook.created and
	// off's (other's is in realm-b).
	require.Len(t, f.repo.byHook(all.ID), 2)

	_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.AuthLoginFailed,
		ActorType: domain.AuditActorAnonymous, TargetUserID: "u-alice", Status: domain.AuditLogFailure,
		Details: map[string]interface{}{"identifier": "alice"}})
	require.NoError(t, err)
	require.Len(t, f.repo.byHook(failed.ID), 1)
	require.Len(t, f.repo.byHook(all.ID), 3)
	require.Empty(t, f.repo.byHook(off.ID), "a disabled webhook queues nothing")
	require.Len(t, f.repo.byHook(other.ID), 1, "its own realm's entries only")
	require.Equal(t, audit.WebhookCreated, f.repo.byHook(other.ID)[0].Action)

	n, err := f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Equal(t, 5, n)
	for _, d := range append(f.repo.byHook(failed.ID), f.repo.byHook(all.ID)...) {
		require.Equal(t, domain.WebhookDelivered, d.Status, d.Action)
		require.Equal(t, 204, d.ResponseStatus)
	}

	// The post to the login_failed webhook: signed with its secret, the
	// entry as the audit export shows it.
	var got post
	for _, p := range f.endpoint.posts {
		if p.url == "https://siem.example/hook" {
			got = p
		}
	}
	d := f.repo.byHook(failed.ID)[0]
	require.Equal(t, d.ID, got.headers["webhook-id"])
	require.Equal(t, "1796720400", got.headers["webhook-timestamp"])
	want, err := service.SignWebhook(failed.Secret, d.ID, f.now.Unix(), got.body)
	require.NoError(t, err)
	require.Equal(t, want, got.headers["webhook-signature"])
	var body struct {
		Type string `json:"type"`
		Data struct {
			ID     string         `json:"id"`
			Target map[string]any `json:"target"`
		} `json:"data"`
	}
	require.NoError(t, json.Unmarshal(got.body, &body))
	require.Equal(t, audit.AuthLoginFailed, body.Type)
	require.Equal(t, d.AuditLogID, body.Data.ID)
	require.Equal(t, "alice", body.Data.Target["username"])

	// A new secret signs the next posts at once (the opened one is kept
	// only while it is the same).
	rotated, err := f.admin.RotateWebhookSecret(ctx, root, &domain.Realm{ID: realmA}, failed.ID)
	require.NoError(t, err)
	_, err = f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.AuthLoginFailed})
	require.NoError(t, err)
	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Equal(t, 2, f.endpoint.postsTo("https://siem.example/hook"))
	var last post
	for _, p := range f.endpoint.posts {
		if p.url == "https://siem.example/hook" {
			last = p
		}
	}
	want, err = service.SignWebhook(rotated.Secret, last.headers["webhook-id"], f.now.Unix(), last.body)
	require.NoError(t, err)
	require.Equal(t, want, last.headers["webhook-signature"])
}

// A dead endpoint holds back its own deliveries, not the other webhooks'.
func TestWebhooks_FailedEndpointPostponesItsOthers(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	down := f.create(t, realmA, service.WebhookInput{URL: ptr("https://down.example/hook"), Events: &[]string{audit.UserInvited}})
	up := f.create(t, realmA, service.WebhookInput{URL: ptr("https://up.example/hook"), Events: &[]string{audit.UserInvited}})
	for range 3 {
		_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.UserInvited})
		require.NoError(t, err)
	}
	f.endpoint.status, f.endpoint.down = 204, "https://down.example/hook"

	_, err := f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Equal(t, 1, f.endpoint.postsTo("https://down.example/hook"), "one attempt, not one per entry")
	require.Equal(t, 3, f.endpoint.postsTo("https://up.example/hook"))
	for _, d := range f.repo.byHook(down.ID) {
		require.Equal(t, domain.WebhookPending, d.Status)
		require.Equal(t, f.now.Add(10*time.Second), d.NextAttemptAt, "all wait for the next try")
	}
	for _, d := range f.repo.byHook(up.ID) {
		require.Equal(t, domain.WebhookDelivered, d.Status)
	}
}

// An endpoint that refuses one entry (a 4xx) is up: the others go on.
func TestWebhooks_RefusedEntryHoldsBackNothingElse(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	h := f.create(t, realmA, service.WebhookInput{URL: ptr("https://strict.example/hook"),
		Events: &[]string{audit.UserInvited, audit.AuthLoginFailed}})
	f.endpoint.status, f.endpoint.refuse = 204, audit.UserInvited
	// The refused one is due first: it is tried before the others.
	_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.UserInvited})
	require.NoError(t, err)
	f.now = f.now.Add(time.Second)
	for range 2 {
		_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.AuthLoginFailed})
		require.NoError(t, err)
	}

	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	for _, d := range f.repo.byHook(h.ID) {
		if d.Action == audit.UserInvited {
			require.Equal(t, domain.WebhookPending, d.Status)
			require.Equal(t, 400, d.ResponseStatus)
			continue
		}
		require.Equal(t, domain.WebhookDelivered, d.Status, "not held back by the refused one")
	}
}

func TestWebhooks_RetryThenGiveUp(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	h := f.create(t, realmA, service.WebhookInput{URL: ptr("https://down.example/hook"), Events: &[]string{audit.UserInvited}})
	_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.UserInvited})
	require.NoError(t, err)
	f.endpoint.status = 503

	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	d := f.repo.byHook(h.ID)[0]
	require.Equal(t, domain.WebhookPending, d.Status)
	require.Equal(t, 503, d.ResponseStatus)
	require.Equal(t, f.now.Add(10*time.Second), d.NextAttemptAt, "tried again later")
	n, err := f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Zero(t, n, "not due yet")

	// The last attempt before the deadline: given up.
	f.now = d.Deadline.Add(-time.Second)
	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	d = f.repo.byHook(h.ID)[0]
	require.Equal(t, domain.WebhookFailed, d.Status)
	require.Len(t, f.endpoint.posts, 2)

	// "Send again": 24 h more, and the endpoint is back.
	f.endpoint.status = 200
	v, err := f.admin.ResendWebhookDelivery(ctx, root, &domain.Realm{ID: realmA}, h.ID, d.ID)
	require.NoError(t, err)
	require.Equal(t, domain.WebhookPending, v.Status)
	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Equal(t, domain.WebhookDelivered, f.repo.byHook(h.ID)[0].Status)
	_, err = f.admin.ResendWebhookDelivery(ctx, root, &domain.Realm{ID: realmA}, h.ID, d.ID)
	var ae *service.AdminError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "webhook_delivered", ae.Code)
}

func TestWebhooks_DisabledAfterQueueing(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	h := f.create(t, realmA, service.WebhookInput{URL: ptr("https://x.example/hook"), Events: &[]string{audit.UserInvited}})
	_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.UserInvited})
	require.NoError(t, err)
	_, err = f.admin.UpdateWebhook(ctx, root, &domain.Realm{ID: realmA}, h.ID, service.WebhookInput{Enabled: ptr(false)})
	require.NoError(t, err)

	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Empty(t, f.endpoint.posts)
	d := f.repo.byHook(h.ID)[0]
	require.Equal(t, domain.WebhookFailed, d.Status)
	require.Equal(t, "webhook disabled", d.LastError)
}

func TestAdminWebhooks_Validation(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	realm := &domain.Realm{ID: realmA}
	invalid := func(err error, field string) {
		t.Helper()
		var ae *service.AdminError
		require.ErrorAs(t, err, &ae)
		require.Equal(t, service.AdminInvalid, ae.Kind)
		require.Equal(t, field, ae.Field)
	}
	for _, u := range []string{"", "http://plain.example/hook", "https://user:pw@x.example/", "ftp://x.example", "https:///nohost", "https://x.example/#frag"} {
		_, err := f.admin.CreateWebhook(ctx, root, realm, service.WebhookInput{URL: ptr(u)})
		invalid(err, "url")
	}
	_, err := f.admin.CreateWebhook(ctx, root, realm, service.WebhookInput{URL: ptr("https://x.example"), Events: &[]string{"user.nope"}})
	invalid(err, "events")

	h := f.create(t, realmA, service.WebhookInput{URL: ptr(" https://x.example/h "),
		Events: &[]string{audit.UserInvited, audit.AuthLoginFailed, audit.UserInvited}})
	require.Equal(t, "https://x.example/h", h.URL)
	require.Equal(t, []string{audit.AuthLoginFailed, audit.UserInvited}, h.Events, "sorted, each once")

	// Another realm's admin sees nothing of it.
	_, err = f.admin.GetWebhook(ctx, &domain.Realm{ID: "realm-b"}, h.ID)
	var ae *service.AdminError
	require.ErrorAs(t, err, &ae)
	require.Equal(t, service.AdminNotFound, ae.Kind)

	// A new secret replaces the old one; the list never shows it.
	r, err := f.admin.RotateWebhookSecret(ctx, root, realm, h.ID)
	require.NoError(t, err)
	require.NotEqual(t, h.Secret, r.Secret)
	list, err := f.admin.ListWebhooks(ctx, realm)
	require.NoError(t, err)
	require.Len(t, list, 1)
	require.Empty(t, list[0].Secret)

	// A key in the query string is never shown; the URL shown back is no
	// change, a hidden query string typed back is refused.
	k := f.create(t, realmA, service.WebhookInput{URL: ptr("https://intake.example/v1?api-key=s3cret")})
	require.Equal(t, "https://intake.example/v1?…", k.URL)
	k, err = f.admin.UpdateWebhook(ctx, root, realm, k.ID, service.WebhookInput{URL: ptr(k.URL), Enabled: ptr(false)})
	require.NoError(t, err)
	stored, err := f.repo.Get(ctx, k.ID)
	require.NoError(t, err)
	require.Equal(t, "https://intake.example/v1?api-key=s3cret", stored.URL)
	_, err = f.admin.UpdateWebhook(ctx, root, realm, k.ID, service.WebhookInput{URL: ptr("https://intake.example/v2?…")})
	invalid(err, "url")

	require.NoError(t, f.admin.DeleteWebhook(ctx, root, realm, h.ID))
	actions := []string{}
	for _, e := range f.entries.byID {
		actions = append(actions, e.Action)
	}
	for _, a := range []string{audit.WebhookCreated, audit.WebhookSecretRotated, audit.WebhookDeleted} {
		require.True(t, slices.Contains(actions, a), a)
	}
}

func TestWebhooks_Discord(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	realm := &domain.Realm{ID: realmA}
	const base, token = "https://discord.com/api/webhooks/123456/", "s3cr3t-T0ken"
	h := f.create(t, realmA, service.WebhookInput{URL: ptr(base + token), Events: &[]string{audit.AuthLoginFailed}})
	require.Equal(t, "json", h.Format, "the default")
	require.Equal(t, base+"…", h.URL, "audit log readers do not see the token, whatever the format")

	var ae *service.AdminError
	_, err := f.admin.UpdateWebhook(ctx, root, realm, h.ID, service.WebhookInput{Format: ptr("fax")})
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "format", ae.Field)
	_, err = f.admin.UpdateWebhook(ctx, root, realm, h.ID, service.WebhookInput{URL: ptr("https://discord.com/api/webhooks/9/…")})
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "url", ae.Field)

	// A Discord message needs a Discord address, whichever of the two changes.
	_, err = f.admin.CreateWebhook(ctx, root, realm, service.WebhookInput{URL: ptr("https://siem.example/hook"), Format: ptr("slack")})
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "url", ae.Field)
	plain := f.create(t, realmA, service.WebhookInput{URL: ptr("https://siem.example/hook")})
	_, err = f.admin.UpdateWebhook(ctx, root, realm, plain.ID, service.WebhookInput{Format: ptr("discord")})
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "url", ae.Field)

	// The console sends the URL as it shows it: the token stays.
	h, err = f.admin.UpdateWebhook(ctx, root, realm, h.ID, service.WebhookInput{URL: ptr(h.URL), Format: ptr("discord")})
	require.NoError(t, err)
	require.Equal(t, "discord", h.Format)

	_, err = f.admin.UpdateWebhook(ctx, root, realm, h.ID, service.WebhookInput{URL: ptr("https://sso.example.com/r/applications/webhooks?edit=1")})
	require.ErrorAs(t, err, &ae)
	require.Equal(t, "url", ae.Field)

	_, err = f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: audit.AuthLoginFailed,
		ActorType: domain.AuditActorAnonymous, TargetUserID: "u-alice", Status: domain.AuditLogFailure, Level: domain.AuditLogInfo,
		Details: map[string]interface{}{"identifier": "alice", "reason": "invalid_credentials", "request_id": "sso-1/x-000001"}})
	require.NoError(t, err)
	_, err = f.svc.DeliverDue(ctx, f.endpoint)
	require.NoError(t, err)
	require.Equal(t, 1, f.endpoint.postsTo(base+token))
	var body struct {
		AvatarURL string `json:"avatar_url"`
		Embeds    []struct {
			Title  string
			Color  int
			Footer struct{ Text string }
			Fields []struct{ Name, Value string }
		}
	}
	var posted []byte
	for _, p := range f.endpoint.posts {
		if p.url == base+token {
			posted = p.body
		}
	}
	require.NoError(t, json.Unmarshal(posted, &body))
	require.Len(t, body.Embeds, 1)
	// In the language of the realm (fr), not in the one of the console.
	require.Equal(t, "Échec de connexion", body.Embeds[0].Title)
	require.Equal(t, audit.AuthLoginFailed, body.Embeds[0].Footer.Text)
	require.Equal(t, "https://acme.example/logo.png", body.AvatarURL, "the picture of the author is the realm's image")
	require.Equal(t, 0xf0b232, body.Embeds[0].Color, "a failure stands out")
	got := map[string]string{}
	for _, x := range body.Embeds[0].Fields {
		got[x.Name] = x.Value
	}
	require.Equal(t, map[string]string{"Realm": "`acme`", "Auteur": "`anonyme`", "Cible": "`alice`", "Statut": "`Échec`",
		"Détails": "**Motif** `mot de passe erroné`"}, got)
}

// The realm's language and image are read once a minute, not for every message.
func TestWebhooks_RealmReadOncePerMinute(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	f.create(t, realmA, service.WebhookInput{URL: ptr("https://discord.com/api/webhooks/1/tok"), Format: ptr("discord"), Events: &[]string{audit.AuthLoginFailed, audit.SettingsUpdated}})
	title := func(action string) string {
		t.Helper()
		f.endpoint.posts = nil
		_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: action})
		require.NoError(t, err)
		_, err = f.svc.DeliverDue(ctx, f.endpoint)
		require.NoError(t, err)
		var body struct{ Embeds []struct{ Title string } }
		require.NoError(t, json.Unmarshal(f.endpoint.posts[len(f.endpoint.posts)-1].body, &body))
		return body.Embeds[0].Title
	}
	require.Equal(t, "Échec de connexion", title(audit.AuthLoginFailed))
	f.settings.mu.Lock()
	f.settings.s.DefaultLocale = "en"
	f.settings.mu.Unlock()
	require.Equal(t, "Échec de connexion", title(audit.AuthLoginFailed), "the language is the one read a moment ago")
	// The entry that announces the change is written with the new language.
	require.Equal(t, "Settings updated", title(audit.SettingsUpdated))
	require.Equal(t, "Sign-in failed", title(audit.AuthLoginFailed), "and what follows too")
	f.settings.mu.Lock()
	f.settings.s.DefaultLocale = "fr"
	f.settings.mu.Unlock()
	f.now = f.now.Add(2 * time.Minute)
	require.Equal(t, "Échec de connexion", title(audit.AuthLoginFailed), "read again after a minute")
}

// The entry that announces a rename is written with the new name, and so are the next ones.
func TestWebhooks_RealmUpdatedReadsTheRealmAgain(t *testing.T) {
	ctx := context.Background()
	f := newWebhookFixture()
	f.create(t, realmA, service.WebhookInput{URL: ptr("https://discord.com/api/webhooks/1/tok"), Format: ptr("discord"),
		Events: &[]string{audit.AuthLoginFailed, audit.RealmUpdated}})
	realmName := func(action string) string {
		t.Helper()
		f.endpoint.posts = nil
		_, err := f.audit.Create(ctx, repository.CreateAuditLogParams{RealmID: realmA, Action: action})
		require.NoError(t, err)
		_, err = f.svc.DeliverDue(ctx, f.endpoint)
		require.NoError(t, err)
		var body struct {
			Embeds []struct {
				Fields []struct{ Name, Value string }
			}
		}
		require.NoError(t, json.Unmarshal(f.endpoint.posts[len(f.endpoint.posts)-1].body, &body))
		for _, x := range body.Embeds[0].Fields {
			if x.Name == "Realm" {
				return x.Value
			}
		}
		return ""
	}
	require.Equal(t, "`acme`", realmName(audit.AuthLoginFailed))
	f.realms.name = "acme-eu"
	require.Equal(t, "`acme`", realmName(audit.AuthLoginFailed), "the name read a moment ago")
	require.Equal(t, "`acme-eu`", realmName(audit.RealmUpdated), "the entry of the change has the new name")
	require.Equal(t, "`acme-eu`", realmName(audit.AuthLoginFailed), "and what follows")
}

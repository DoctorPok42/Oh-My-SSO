package entstore_test

import (
	"context"
	"testing"
	"time"

	"github.com/google/uuid"

	"sso.internal/sso/internal/core/domain"
	"sso.internal/sso/internal/core/repository"
	"sso.internal/sso/internal/storage/entstore"
)

func TestClientAppCRUD(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	realm := newTestRealm(t, ctx, client)
	clientRepo := entstore.NewClientRepository(client)

	name := "test-client-" + uuid.NewString()[:8]

	app, err := clientRepo.Create(ctx, repository.CreateClientAppParams{
		RealmID:  realm.ID,
		Name:     name,
		Protocol: domain.ClientAppProtocolOIDC,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if app.ID == "" {
		t.Fatal("Create: expected a generated ID, got empty string")
	}
	if app.Status != domain.ClientAppActive {
		t.Errorf("Create: Status = %q, want default %q", app.Status, domain.ClientAppActive)
	}
	if app.Protocol != domain.ClientAppProtocolOIDC {
		t.Errorf("Create: Protocol = %q, want %q", app.Protocol, domain.ClientAppProtocolOIDC)
	}

	got, err := clientRepo.GetByID(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetByID: %v", err)
	}
	if got.Name != name {
		t.Errorf("GetByID: Name = %q, want %q", got.Name, name)
	}

	newName := "renamed-" + name
	clientID := "abc123"
	updated, err := clientRepo.Update(ctx, app.ID, repository.UpdateClientAppParams{
		Name:     &newName,
		ClientID: &clientID,
	})
	if err != nil {
		t.Fatalf("Update: %v", err)
	}
	if updated.Name != newName {
		t.Errorf("Update: Name = %q, want %q", updated.Name, newName)
	}
	if updated.ClientID != clientID {
		t.Errorf("Update: ClientID = %q, want %q", updated.ClientID, clientID)
	}

	byClientID, err := clientRepo.GetByRealmAndClientID(ctx, realm.ID, clientID)
	if err != nil {
		t.Fatalf("GetByRealmAndClientID: %v", err)
	}
	if byClientID.ID != app.ID {
		t.Errorf("GetByRealmAndClientID: ID = %q, want %q", byClientID.ID, app.ID)
	}

	list, err := clientRepo.ListByRealm(ctx, realm.ID)
	if err != nil {
		t.Fatalf("ListByRealm: %v", err)
	}
	if len(list) != 1 {
		t.Errorf("ListByRealm: got %d client(s), want 1", len(list))
	}

	if err := clientRepo.Delete(ctx, app.ID); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	afterDelete, err := clientRepo.GetByID(ctx, app.ID)
	if err != nil {
		t.Fatalf("GetByID after soft delete: %v", err)
	}
	if !afterDelete.IsDeleted() {
		t.Error("GetByID after Delete: attendu IsDeleted() == true (soft delete)")
	}
}

// Of two instances that read the same last attempt, the database lets one
// claim the metadata check; the other one loses.
func TestClaimMetadataCheck(t *testing.T) {
	ctx := context.Background()
	client := newTestClient(t)
	realm := newTestRealm(t, ctx, client)
	repo := entstore.NewClientRepository(client)
	app, err := repo.Create(ctx, repository.CreateClientAppParams{
		RealmID: realm.ID, Name: "sp-" + uuid.NewString()[:8], Protocol: domain.ClientAppProtocolSAML2,
	})
	if err != nil {
		t.Fatalf("Create: %v", err)
	}
	if !app.MetadataAutoApply || app.MetadataCheckedAt != nil {
		t.Fatalf("defaults: auto apply %v, checked at %v", app.MetadataAutoApply, app.MetadataCheckedAt)
	}

	first := time.Now().UTC().Truncate(time.Microsecond)
	for i, want := range []bool{true, false} { // never checked: one winner
		ok, err := repo.ClaimMetadataCheck(ctx, app.ID, nil, first)
		if err != nil || ok != want {
			t.Fatalf("claim %d from never: ok=%v err=%v, want %v", i, ok, err, want)
		}
	}
	got, _ := repo.GetByID(ctx, app.ID)
	if got.MetadataCheckedAt == nil || !got.MetadataCheckedAt.Equal(first) {
		t.Fatalf("MetadataCheckedAt = %v, want %v", got.MetadataCheckedAt, first)
	}
	next := first.Add(time.Hour)
	if ok, err := repo.ClaimMetadataCheck(ctx, app.ID, got.MetadataCheckedAt, next); err != nil || !ok {
		t.Fatalf("claim from the last attempt: ok=%v err=%v", ok, err)
	}
	if ok, _ := repo.ClaimMetadataCheck(ctx, app.ID, got.MetadataCheckedAt, next.Add(time.Hour)); ok {
		t.Fatal("a stale previous attempt must lose")
	}
}

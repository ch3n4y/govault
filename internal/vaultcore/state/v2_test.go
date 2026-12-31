package state_test

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/ch3n4y/govault/internal/fakeserver"
	"github.com/ch3n4y/govault/internal/vaultcore/api"
	"github.com/ch3n4y/govault/internal/vaultcore/state"
	"github.com/ch3n4y/govault/internal/vaultcore/store"
)

func loginV2(t *testing.T) (*fakeserver.Server, *state.Service) {
	t.Helper()
	srv := fakeserver.New(fakeserver.WithV2Encryption())
	t.Cleanup(srv.Close)
	svc, err := state.NewService(state.ServiceConfig{Store: store.NewFileStore(t.TempDir()), Secrets: memSecrets{}, DeviceID: "dev", HTTPClient: srv.Client()})
	if err != nil {
		t.Fatal(err)
	}
	if err := svc.Login(context.Background(), state.LoginRequest{ServerURL: srv.URL(), Email: fakeserver.Email, MasterPassword: []byte(fakeserver.Password)}); err != nil {
		t.Fatal(err)
	}
	return srv, svc
}

// A V2 account logs in, verifies its signed state, and reads personal,
// per-item-key, organization, and folder data.
func TestV2LoginAndRead(t *testing.T) {
	_, svc := loginV2(t)
	if got := svc.SecurityVersion(); got != 2 {
		t.Fatalf("SecurityVersion = %d, want 2", got)
	}
	gh, err := svc.GetCipher(fakeserver.ItemGitHub)
	if err != nil || gh.Name != "GitHub" || gh.Login == nil || gh.Login.Password != "gh-secret" {
		t.Fatalf("per-item-key item: %+v, %v", gh, err)
	}
	note, err := svc.GetCipher(fakeserver.ItemNote)
	if err != nil || note.Name != "Recovery codes" || !strings.Contains(note.Notes, "code-1") {
		t.Fatalf("user-key item: %+v, %v", note, err)
	}
	shared, err := svc.GetCipher(fakeserver.ItemOrgShared)
	if err != nil || shared.Name != "Shared DB" || shared.Login == nil || shared.Login.Password != "db-secret" {
		t.Fatalf("organization item: %+v, %v", shared, err)
	}
	folders := svc.Folders()
	names := map[string]bool{}
	for _, f := range folders {
		names[f.Name] = true
	}
	if !names["Work"] || !names["Home"] {
		t.Fatalf("folders: %+v", folders)
	}
	body, name, err := svc.DownloadAttachment(context.Background(), fakeserver.ItemGitHub, fakeserver.AttachmentID)
	if err != nil || name != fakeserver.AttachmentName || string(body) != fakeserver.AttachmentBody {
		t.Fatalf("attachment: %q %q, %v", name, body, err)
	}
}

// Writes under a V2 user key go out as type 7 EncStrings with the key ID,
// and read back after a lock and password unlock from the snapshot.
func TestV2WriteAndUnlock(t *testing.T) {
	srv, svc := loginV2(t)
	ctx := context.Background()

	created, err := svc.SaveCipher(ctx, &state.Cipher{
		Type:  api.CipherTypeLogin,
		Name:  "V2 login",
		Login: &state.Login{Username: "alice", Password: "v2-secret"},
	})
	if err != nil {
		t.Fatal(err)
	}
	folder, err := svc.SaveFolder(ctx, &state.Folder{Name: "V2 folder"})
	if err != nil {
		t.Fatal(err)
	}
	created.FolderID = &folder.ID
	created.Login.Password = "v2-secret-2"
	if _, err := svc.SaveCipher(ctx, created); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.UploadAttachment(ctx, created.ID, "v2.txt", []byte("v2 attachment")); err != nil {
		t.Fatal(err)
	}

	// The create request carried type 7 fields and the key ID.
	var sawType7, sawKeyID bool
	for _, r := range srv.Requests() {
		if r.Method != "POST" {
			continue
		}
		sawType7 = sawType7 || strings.Contains(r.Body, `"7.`)
		sawKeyID = sawKeyID || strings.Contains(r.Body, "encryptedByKeyId")
	}
	if !sawType7 || !sawKeyID {
		t.Fatalf("write requests: type7=%v keyID=%v", sawType7, sawKeyID)
	}

	svc.Lock()
	if err := svc.UnlockWithPassword(ctx, []byte(fakeserver.Password)); err != nil {
		t.Fatal(err)
	}
	if got := svc.SecurityVersion(); got != 2 {
		t.Fatalf("SecurityVersion after unlock = %d, want 2", got)
	}
	got, err := svc.GetCipher(created.ID)
	if err != nil || got.Name != "V2 login" || got.Login.Password != "v2-secret-2" || got.FolderID == nil || *got.FolderID != folder.ID {
		t.Fatalf("after unlock: %+v, %v", got, err)
	}
	if len(got.Attachments) != 1 {
		t.Fatalf("attachments after unlock: %+v", got.Attachments)
	}
	body, name, err := svc.DownloadAttachment(ctx, created.ID, got.Attachments[0].ID)
	if err != nil || name != "v2.txt" || !bytes.Equal(body, []byte("v2 attachment")) {
		t.Fatalf("uploaded attachment: %q %q, %v", name, body, err)
	}
}

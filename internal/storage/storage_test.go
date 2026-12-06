package storage

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"database/sql/driver"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/0xyz-exe/godrop/internal/auth"
	"modernc.org/sqlite"
)

func fixture(t *testing.T, limit int64) (*Store, *auth.Store, auth.User) {
	t.Helper()
	users, err := auth.Open(context.Background(), "file:"+strings.ReplaceAll(t.Name(), "/", "_")+"?mode=memory&cache=shared", false)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = users.Close() })
	if err = users.Setup(context.Background(), "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	var owner auth.User
	if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
		t.Fatal(err)
	}
	store, err := New(users.Database(), filepath.Join(t.TempDir(), "objects"), limit)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	return store, users, owner
}

func TestRootedFilesystemRejectsSymlinkEscape(t *testing.T) {
	store, _, owner := fixture(t, 1024)
	defer store.Close()
	file, err := store.upload(context.Background(), owner, "safe.txt", "text/plain", strings.NewReader("safe"))
	if err != nil {
		t.Fatal(err)
	}
	var storageID string
	if err = store.db.QueryRow("SELECT storage_id FROM files WHERE id=?", file.ID).Scan(&storageID); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err = os.WriteFile(outside, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	object := storageID + ".blob"
	if err = store.fsRoot.Remove(object); err != nil {
		t.Fatal(err)
	}
	if err = store.fsRoot.Symlink(outside, object); err != nil {
		t.Skipf("symlink unavailable: %v", err)
	}
	if _, _, err = store.Download(context.Background(), owner, file.ID); err == nil {
		t.Fatal("download followed an escaping symlink")
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "secret" {
		t.Fatalf("outside target changed: %q, %v", got, err)
	}
}

func TestRootedFilesystemSymlinkSubstitutionRace(t *testing.T) {
	store, _, owner := fixture(t, 1024)
	file, err := store.upload(context.Background(), owner, "safe.txt", "text/plain", strings.NewReader("inside"))
	if err != nil {
		t.Fatal(err)
	}
	var storageID string
	if err = store.db.QueryRow("SELECT storage_id FROM files WHERE id=?", file.ID).Scan(&storageID); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err = os.WriteFile(outside, []byte("outside-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	object := storageID + ".blob"
	stop := make(chan struct{})
	mutated := make(chan struct{})
	go func() {
		defer close(mutated)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = store.fsRoot.Remove(object)
			_ = store.fsRoot.Symlink(outside, object)
			_ = store.fsRoot.Remove(object)
			_ = store.fsRoot.WriteFile(object, []byte("inside"), 0600)
		}
	}()
	for i := 0; i < 200; i++ {
		_, fh, downloadErr := store.Download(context.Background(), owner, file.ID)
		if downloadErr == nil {
			content, readErr := io.ReadAll(fh)
			_ = fh.Close()
			if readErr != nil || string(content) == "outside-secret" {
				close(stop)
				<-mutated
				t.Fatalf("read substituted object %q: %v", content, readErr)
			}
		}
	}
	close(stop)
	<-mutated
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "outside-secret" {
		t.Fatalf("outside target changed: %q, %v", got, err)
	}
}

func TestWindowsJunctionIsConfinedByRoot(t *testing.T) {
	if os.PathSeparator != '\\' {
		t.Skip("Windows reparse-point semantics")
	}
	store, _, owner := fixture(t, 1024)
	file, err := store.upload(context.Background(), owner, "safe.txt", "text/plain", strings.NewReader("inside"))
	if err != nil {
		t.Fatal(err)
	}
	var storageID string
	if err = store.db.QueryRow("SELECT storage_id FROM files WHERE id=?", file.ID).Scan(&storageID); err != nil {
		t.Fatal(err)
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err = os.Mkdir(outside, 0700); err != nil {
		t.Fatal(err)
	}
	if err = os.WriteFile(filepath.Join(outside, "payload"), []byte("junction-secret"), 0600); err != nil {
		t.Fatal(err)
	}
	junction := filepath.Join(store.root, storageID+".blob")
	if err = os.Remove(junction); err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("cmd.exe", "/c", "mklink", "/J", junction, outside)
	if output, runErr := cmd.CombinedOutput(); runErr != nil {
		t.Skipf("junction creation unavailable: %v: %s", runErr, output)
	}
	defer func() { _ = os.Remove(junction) }()
	if _, _, err = store.Download(context.Background(), owner, file.ID); err == nil {
		t.Fatal("download accepted a junction in place of an object file")
	}
	got, err := os.ReadFile(filepath.Join(outside, "payload"))
	if err != nil || string(got) != "junction-secret" {
		t.Fatalf("junction target changed: %q, %v", got, err)
	}
}

func TestUploadCrashRecoverySubprocess(t *testing.T) {
	if os.Getenv("GODROP_MULTI_CHILD") == "1" {
		runMultiProcessChild()
		return
	}
	if os.Getenv("GODROP_CRASH_CHILD") == "1" {
		phase := os.Getenv("GODROP_CRASH_PHASE")
		root := os.Getenv("GODROP_CRASH_ROOT")
		dbPath := os.Getenv("GODROP_CRASH_DB")
		users, err := auth.Open(context.Background(), dbPath, false)
		if err != nil {
			os.Exit(70)
		}
		var owner auth.User
		if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
			os.Exit(71)
		}
		store, err := New(users.Database(), root, 1024)
		if err != nil {
			os.Exit(72)
		}
		if phase == "" {
			_ = store.Close()
		}
		crash := func(point string) {
			if phase == point {
				fmt.Println("CRASH_READY")
				os.Exit(23)
			}
		}
		store.afterStage = func(string) { crash("stage") }
		store.afterPublish = func(string) { crash("publish") }
		store.afterMetadata = func(string) { crash("metadata") }
		_, _ = store.upload(context.Background(), owner, "crash.txt", "text/plain", strings.NewReader("crash-data"))
		os.Exit(73)
	}
	for _, phase := range []string{"stage", "publish", "metadata"} {
		t.Run(phase, func(t *testing.T) {
			dbPath := filepath.Join(t.TempDir(), "state.db")
			users, err := auth.Open(context.Background(), dbPath, false)
			if err = users.Setup(context.Background(), "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
				t.Fatal(err)
			}
			var owner auth.User
			if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
				t.Fatal(err)
			}
			root := filepath.Join(t.TempDir(), "objects")
			store, err := New(users.Database(), root, 1024)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = store.Close() })
			store.afterStage = func(p string) {
				if phase == "stage" {
					fmt.Println("CRASH_READY")
					os.Exit(23)
				}
			}
			store.afterPublish = func(p string) {
				if phase == "publish" {
					fmt.Println("CRASH_READY")
					os.Exit(23)
				}
			}
			store.afterMetadata = func(p string) {
				if phase == "metadata" {
					fmt.Println("CRASH_READY")
					os.Exit(23)
				}
			}
			cmd := exec.Command(os.Args[0], "-test.run=^TestUploadCrashRecoverySubprocess$")
			cmd.Env = append(os.Environ(), "GODROP_CRASH_CHILD=1", "GODROP_CRASH_PHASE="+phase, "GODROP_CRASH_ROOT="+root, "GODROP_CRASH_DB="+dbPath)
			out, runErr := cmd.CombinedOutput()
			if exit, ok := runErr.(*exec.ExitError); !ok || exit.ExitCode() != 23 || !strings.Contains(string(out), "CRASH_READY") {
				t.Fatalf("child did not reach %s checkpoint: err=%v out=%s", phase, runErr, out)
			}
			if _, err = users.Database().Exec("UPDATE upload_reservations SET created_at=0"); err != nil {
				t.Fatal(err)
			}
			if err = users.Close(); err != nil {
				t.Fatal(err)
			}
			for _, entry := range mustReadDir(t, root) {
				path := filepath.Join(root, entry.Name())
				old := time.Now().Add(-48 * time.Hour)
				if err = os.Chtimes(path, old, old); err != nil {
					t.Fatal(err)
				}
			}
			recoveredDB, err := auth.Open(context.Background(), dbPath, false)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = recoveredDB.Close() })
			recovered, err := New(recoveredDB.Database(), root, 1024)
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = recovered.Close() })
			entries, err := os.ReadDir(root)
			if err != nil {
				t.Fatal(err)
			}
			var files int
			if err = recovered.db.QueryRow("SELECT count(*) FROM files").Scan(&files); err != nil {
				t.Fatal(err)
			}
			switch phase {
			case "stage", "publish":
				if files != 0 || len(entries) != 0 {
					t.Fatalf("phase=%s files=%d entries=%v", phase, files, entries)
				}
			case "metadata":
				if files != 1 || len(entries) != 1 || entries[0].Name() == "" {
					t.Fatalf("committed upload lost after recovery: files=%d entries=%v", files, entries)
				}
			}
			if err = users.Close(); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func runMultiProcessChild() {
	role, root, dbPath := os.Getenv("GODROP_MULTI_ROLE"), os.Getenv("GODROP_MULTI_ROOT"), os.Getenv("GODROP_MULTI_DB")
	users, err := auth.Open(context.Background(), dbPath, false)
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(70)
	}
	defer users.Close()
	if role == "upload" {
		var owner auth.User
		if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(71)
		}
		store, err := newWithLease(users.Database(), root, 1024, 3*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(72)
		}
		store.leaseInterval = 20 * time.Millisecond
		r, w := io.Pipe()
		go func() {
			_, _ = io.WriteString(w, "active-upload-data")
			fmt.Println("UPLOAD_READER_READY")
			_, _ = os.Stdin.Read(make([]byte, 1))
			_ = w.Close()
		}()
		if _, err = store.Upload(context.Background(), owner, "active.txt", "text/plain", r); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(73)
		}
		return
	}
	if role == "recover" {
		fmt.Println("RECOVERY_READY")
		if _, err = os.Stdin.Read(make([]byte, 1)); err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(74)
		}
		store, err := newWithLease(users.Database(), root, 1024, 3*time.Second)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(75)
		}
		used, reserved, _, err := store.Usage(context.Background(), 1)
		entries, readErr := os.ReadDir(root)
		if err != nil || readErr != nil || used != 0 || reserved == 0 || len(entries) != 1 || !isStagingName(entries[0].Name()) {
			fmt.Fprintf(os.Stderr, "recovery removed live upload: used=%d reserved=%d entries=%v err=%v readErr=%v\n", used, reserved, entries, err, readErr)
			os.Exit(76)
		}
		fmt.Println("RECOVERY_OK")
		return
	}
	os.Exit(77)
}

func TestRecoveryInSecondProcessPreservesActiveUpload(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "shared.db")
	users, err := auth.Open(context.Background(), dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = users.Setup(context.Background(), "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	if err = users.Close(); err != nil {
		t.Fatal(err)
	}
	root := filepath.Join(t.TempDir(), "objects")
	if err = os.MkdirAll(root, 0700); err != nil {
		t.Fatal(err)
	}
	baseEnv := append(os.Environ(), "GODROP_MULTI_CHILD=1", "GODROP_MULTI_ROOT="+root, "GODROP_MULTI_DB="+dbPath)
	uploadCtx, cancelUpload := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancelUpload()
	upload := exec.CommandContext(uploadCtx, os.Args[0], "-test.run=^TestUploadCrashRecoverySubprocess$")
	upload.Env = append(baseEnv, "GODROP_MULTI_ROLE=upload")
	uploadOut, err := upload.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	uploadIn, err := upload.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	uploadErr, err := upload.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = upload.Start(); err != nil {
		t.Fatal(err)
	}
	uploadReader := bufio.NewReader(uploadOut)
	ready, err := uploadReader.ReadString('\n')
	if err != nil || strings.TrimSpace(ready) != "UPLOAD_READER_READY" {
		_ = upload.Process.Kill()
		_, _ = io.Copy(io.Discard, uploadOut)
		stderr, _ := io.ReadAll(uploadErr)
		_ = upload.Wait()
		t.Fatalf("upload subprocess not ready: %q %v stderr=%s", ready, err, stderr)
	}
	t.Cleanup(func() {
		_ = upload.Process.Kill()
		_, _ = io.Copy(io.Discard, uploadOut)
		_, _ = io.Copy(io.Discard, uploadErr)
		_ = upload.Wait()
	})
	deadline := time.Now().Add(5 * time.Second)
	var uploadID string
	for time.Now().Before(deadline) {
		entries, readErr := os.ReadDir(root)
		if readErr == nil && len(entries) == 1 && isStagingName(entries[0].Name()) {
			uploadID = strings.TrimSuffix(strings.TrimPrefix(entries[0].Name(), "."), ".upload")
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if uploadID == "" {
		_ = upload.Process.Kill()
		_, _ = io.Copy(io.Discard, uploadOut)
		stderr, _ := io.ReadAll(uploadErr)
		_ = upload.Wait()
		t.Fatalf("upload subprocess never created its staging file: stderr=%s", stderr)
	}
	// Age the stage beyond the lease cutoff while the uploader continues heartbeating.
	stagedPath := filepath.Join(root, "."+uploadID+".upload")
	old := time.Now().Add(-5 * time.Second)
	if err = os.Chtimes(stagedPath, old, old); err != nil {
		t.Fatal(err)
	}
	time.Sleep(250 * time.Millisecond)
	recover := exec.Command(os.Args[0], "-test.run=^TestUploadCrashRecoverySubprocess$")
	recover.Env = append(baseEnv, "GODROP_MULTI_ROLE=recover")
	recoverIn, err := recover.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	recoverOut, err := recover.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	recoverErr, err := recover.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err = recover.Start(); err != nil {
		t.Fatal(err)
	}
	r := bufio.NewReader(recoverOut)
	line, err := r.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "RECOVERY_READY" {
		t.Fatalf("recovery subprocess not ready: line=%q err=%v", line, err)
	}
	if _, err = io.WriteString(recoverIn, "x"); err != nil {
		t.Fatal(err)
	}
	line, err = r.ReadString('\n')
	if err != nil || strings.TrimSpace(line) != "RECOVERY_OK" {
		b, _ := io.ReadAll(recoverErr)
		t.Fatalf("recovery failed: line=%q err=%v stderr=%s", line, err, b)
	}
	if err = recover.Wait(); err != nil {
		t.Fatalf("recovery subprocess: %v", err)
	}
	if _, err = io.WriteString(uploadIn, "x"); err != nil {
		t.Fatal(err)
	}
	_, _ = io.Copy(io.Discard, uploadOut)
	_, _ = io.Copy(io.Discard, uploadErr)
	if err = upload.Wait(); err != nil {
		t.Fatalf("upload subprocess: %v", err)
	}
	users, err = auth.Open(context.Background(), dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	var used, reserved int64
	if err = users.Database().QueryRow("SELECT COALESCE(sum(size),0) FROM files").Scan(&used); err != nil {
		t.Fatal(err)
	}
	if err = users.Database().QueryRow("SELECT count(*) FROM upload_reservations").Scan(&reserved); err != nil {
		t.Fatal(err)
	}
	entries, err := os.ReadDir(root)
	if err != nil || len(entries) != 1 || !isBlobName(entries[0].Name()) || used != int64(len("active-upload-data")) || reserved != 0 {
		t.Fatalf("upload completion mismatch: entries=%v used=%d reservations=%d err=%v", entries, used, reserved, err)
	}
	if err = users.Close(); err != nil {
		t.Fatal(err)
	}
}

func mustReadDir(t *testing.T, root string) []os.DirEntry {
	t.Helper()
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	return entries
}

func TestRecoveryRemovesOnlyRecognizedOrphans(t *testing.T) {
	store, _, owner := fixture(t, 1024)
	kept, err := store.Upload(context.Background(), owner, "keep.txt", "text/plain", strings.NewReader("kept"))
	if err != nil {
		t.Fatal(err)
	}
	var validID string
	if err = store.db.QueryRow("SELECT storage_id FROM files WHERE id=?", kept.ID).Scan(&validID); err != nil {
		t.Fatal(err)
	}
	orphanID := strings.Repeat("a", 32)
	for name, data := range map[string]string{orphanID + ".blob": "orphan", "." + orphanID + ".upload": "partial", "operator.notes": "keep", ".not-a-storage-id.upload": "keep"} {
		if err = os.WriteFile(filepath.Join(store.root, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
		if err = os.Chtimes(filepath.Join(store.root, name), time.Now().Add(-48*time.Hour), time.Now().Add(-48*time.Hour)); err != nil {
			t.Fatal(err)
		}
	}
	if err = store.Recover(context.Background(), 24*time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{validID + ".blob", "operator.notes", ".not-a-storage-id.upload"} {
		if _, err = os.Stat(filepath.Join(store.root, name)); err != nil {
			t.Errorf("expected preserved %q: %v", name, err)
		}
	}
	for _, name := range []string{orphanID + ".blob", "." + orphanID + ".upload"} {
		if _, err = os.Stat(filepath.Join(store.root, name)); !os.IsNotExist(err) {
			t.Errorf("orphan %q remains: %v", name, err)
		}
	}
}

func TestLongUploadReservationSurvivesRecovery(t *testing.T) {
	store, users, owner := fixture(t, 1024)
	store.leaseTTL = 100 * time.Millisecond
	store.leaseInterval = 20 * time.Millisecond
	started, release := make(chan struct{}), make(chan struct{})
	result := make(chan error, 1)
	go func() {
		_, err := store.Upload(context.Background(), owner, "slow.bin", "application/octet-stream", &blockingReader{started: started, release: release})
		result <- err
	}()
	<-started
	time.Sleep(250 * time.Millisecond)
	other, err := New(users.Database(), store.root, store.maxBytes)
	if err != nil {
		close(release)
		t.Fatal(err)
	}
	defer other.Close()
	_, reserved, quota, err := other.Usage(context.Background(), owner.ID)
	if err != nil || reserved == 0 || quota < reserved {
		close(release)
		t.Fatalf("active reservation lost: reserved=%d quota=%d err=%v", reserved, quota, err)
	}
	close(release)
	if err = <-result; err != nil {
		t.Fatal(err)
	}
	used, reserved, _, err := other.Usage(context.Background(), owner.ID)
	if err != nil || used == 0 || reserved != 0 {
		t.Fatalf("upload completion not reconciled: used=%d reserved=%d err=%v", used, reserved, err)
	}
}

type blockingReader struct {
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (r *blockingReader) Read(p []byte) (int, error) {
	r.once.Do(func() { close(r.started); <-r.release })
	return copy(p, "slow data"), io.EOF
}

func TestUploadCancellationClosesReaderAndReleasesReservation(t *testing.T) {
	store, _, owner := fixture(t, 1024)
	reader, writer := io.Pipe()
	ctx, cancel := context.WithCancel(context.Background())
	result := make(chan error, 1)
	go func() {
		_, err := store.Upload(ctx, owner, "cancel.txt", "text/plain", reader)
		result <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		var n int
		if err := store.db.QueryRow("SELECT count(*) FROM upload_reservations").Scan(&n); err == nil && n == 1 {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("upload error=%v, want context canceled", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("canceled upload remained blocked reading source")
	}
	_ = writer.Close()
	var reservations int
	if err := store.db.QueryRow("SELECT count(*) FROM upload_reservations").Scan(&reservations); err != nil || reservations != 0 {
		t.Fatalf("reservations=%d err=%v", reservations, err)
	}
	entries, err := os.ReadDir(store.root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("canceled upload left artifacts: %v err=%v", entries, err)
	}
}

func TestUploadHeartbeatFailureAbortsAndCleansUp(t *testing.T) {
	store, users, owner := fixture(t, 1024)
	store.leaseTTL = 100 * time.Millisecond
	store.leaseInterval = 10 * time.Millisecond
	reader, writer := io.Pipe()
	result := make(chan error, 1)
	go func() {
		_, err := store.Upload(context.Background(), owner, "lease-lost.txt", "text/plain", reader)
		result <- err
	}()
	deadline := time.Now().Add(3 * time.Second)
	var storageID string
	for time.Now().Before(deadline) {
		if err := users.Database().QueryRow("SELECT storage_id FROM upload_reservations LIMIT 1").Scan(&storageID); err == nil {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	if storageID == "" {
		_ = writer.Close()
		t.Fatal("upload reservation was not created")
	}
	if _, err := users.Database().Exec("DELETE FROM upload_reservations WHERE storage_id=?", storageID); err != nil {
		_ = writer.Close()
		t.Fatal(err)
	}
	select {
	case err := <-result:
		if err == nil || !strings.Contains(err.Error(), "reservation was lost") {
			t.Fatalf("upload error=%v, want reservation loss", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("lost lease did not abort blocked source read")
	}
	_ = writer.Close()
	entries, err := os.ReadDir(store.root)
	if err != nil || len(entries) != 0 {
		t.Fatalf("lease-lost upload left artifacts: %v err=%v", entries, err)
	}
}

func TestUploadFilesystemAndDatabaseFaults(t *testing.T) {
	tests := []struct {
		name     string
		inject   func(*Store, *auth.Store, int64) error
		wantErr  string
		wantFile bool
	}{
		{name: "stage sync", inject: func(s *Store, _ *auth.Store, _ int64) error {
			s.stageSync = func(*os.File) error { return errors.New("injected stage sync failure") }
			return nil
		}, wantErr: "injected stage sync failure"},
		{name: "object publication", inject: func(s *Store, _ *auth.Store, _ int64) error {
			s.publishLink = func(string, string) error { return errors.New("injected publication failure") }
			return nil
		}, wantErr: "publish upload: injected publication failure"},
		{name: "metadata write", inject: func(_ *Store, u *auth.Store, _ int64) error {
			_, err := u.Database().Exec(`CREATE TRIGGER fail_upload_metadata BEFORE INSERT ON files BEGIN SELECT RAISE(ABORT, 'injected metadata failure'); END`)
			return err
		}, wantErr: "injected metadata failure"},
		{name: "ambiguous commit acknowledgement", inject: func(s *Store, _ *auth.Store, _ int64) error {
			s.afterMetadataCommit = func() error { return errors.New("injected lost commit acknowledgement") }
			return nil
		}, wantErr: "metadata commit confirmation: injected lost commit acknowledgement", wantFile: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			store, users, owner := fixture(t, 1024)
			if err := tt.inject(store, users, owner.ID); err != nil {
				t.Fatal(err)
			}
			out, uploadErr := store.Upload(context.Background(), owner, "fault.txt", "text/plain", strings.NewReader("fault-data"))
			if uploadErr == nil || !strings.Contains(uploadErr.Error(), tt.wantErr) {
				t.Fatalf("upload error=%v want containing %q", uploadErr, tt.wantErr)
			}
			var files, reservations int
			if err := users.Database().QueryRow("SELECT count(*) FROM files").Scan(&files); err != nil {
				t.Fatal(err)
			}
			if err := users.Database().QueryRow("SELECT count(*) FROM upload_reservations").Scan(&reservations); err != nil {
				t.Fatal(err)
			}
			entries, err := os.ReadDir(store.root)
			if err != nil {
				t.Fatal(err)
			}
			if tt.wantFile {
				if files != 1 || reservations != 0 || len(entries) != 1 || !isBlobName(entries[0].Name()) {
					t.Fatalf("committed-but-error state: files=%d reservations=%d entries=%v", files, reservations, entries)
				}
				var f File
				if err := users.Database().QueryRow("SELECT id,name,size,sha256,created_at FROM files LIMIT 1").Scan(&f.ID, &f.Name, &f.Size, &f.SHA256, &f.CreatedAt); err != nil {
					t.Fatal(err)
				}
				_, blob, err := store.Download(context.Background(), owner, f.ID)
				if err != nil {
					t.Fatalf("committed metadata is not downloadable: %v", err)
				}
				defer blob.Close()
				content, err := io.ReadAll(blob)
				if err != nil || string(content) != "fault-data" {
					t.Fatalf("committed blob content=%q err=%v", content, err)
				}
			} else if files != 0 || reservations != 0 || len(entries) != 0 {
				t.Fatalf("failed upload left state: files=%d reservations=%d entries=%v", files, reservations, entries)
			}
			if tt.wantFile && out.ID != 0 {
				t.Fatalf("ambiguous error unexpectedly returned file result: %+v", out)
			}
		})
	}
}

var commitDriverSequence atomic.Uint64

type commitFailureDriver struct {
	inner driver.Driver
	mode  *atomic.Int32 // 1 fails before commit; 2 commits then loses acknowledgement
}

type commitFailureConn struct {
	inner driver.Conn
	mode  *atomic.Int32
}

type commitFailureTx struct {
	inner driver.Tx
	mode  *atomic.Int32
}

func (d commitFailureDriver) Open(name string) (driver.Conn, error) {
	conn, err := d.inner.Open(name)
	if err != nil {
		return nil, err
	}
	return commitFailureConn{inner: conn, mode: d.mode}, nil
}
func (c commitFailureConn) Prepare(query string) (driver.Stmt, error) { return c.inner.Prepare(query) }
func (c commitFailureConn) Close() error                              { return c.inner.Close() }
func (c commitFailureConn) Begin() (driver.Tx, error) {
	tx, err := c.inner.Begin()
	if err != nil {
		return nil, err
	}
	return commitFailureTx{inner: tx, mode: c.mode}, nil
}
func (c commitFailureConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	beginner, ok := c.inner.(driver.ConnBeginTx)
	if !ok {
		return nil, errors.New("underlying sqlite connection lacks BeginTx")
	}
	tx, err := beginner.BeginTx(ctx, opts)
	if err != nil {
		return nil, err
	}
	return commitFailureTx{inner: tx, mode: c.mode}, nil
}
func (tx commitFailureTx) Rollback() error { return tx.inner.Rollback() }
func (tx commitFailureTx) Commit() error {
	mode := tx.mode.Load()
	if mode == 1 && tx.mode.CompareAndSwap(1, 0) {
		_ = tx.inner.Rollback()
		return errors.New("injected failure before SQLite commit")
	}
	if mode == 3 || mode == 4 {
		if err := tx.inner.Commit(); err != nil {
			return err
		}
		next := int32(2)
		if mode == 3 {
			next = 1
		}
		tx.mode.CompareAndSwap(mode, next)
		return nil
	}
	if mode == 2 && tx.mode.CompareAndSwap(2, 0) {
		if err := tx.inner.Commit(); err != nil {
			return err
		}
		return errors.New("injected connection loss after SQLite commit")
	}
	if err := tx.inner.Commit(); err != nil {
		return err
	}
	return nil
}

func TestUploadActualCommitAcknowledgementFailurePreservesCommittedObject(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	root := filepath.Join(t.TempDir(), "objects")
	users, err := auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = users.Setup(ctx, "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	var owner auth.User
	if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
		t.Fatal(err)
	}
	if err = users.Close(); err != nil {
		t.Fatal(err)
	}
	mode := &atomic.Int32{}
	inner := &sqlite.Driver{}
	driverName := "godrop-commit-error-" + strconv.FormatUint(commitDriverSequence.Add(1), 10)
	sql.Register(driverName, commitFailureDriver{inner: inner, mode: mode})
	db, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(db, root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	mode.Store(4) // Reservation and release commits pass; metadata commit loses acknowledgement.
	if _, err = store.Upload(ctx, owner, "committed.txt", "text/plain", strings.NewReader("committed-data")); err == nil || !strings.Contains(err.Error(), "injected connection loss after SQLite commit") {
		t.Fatalf("upload error=%v; expected post-commit acknowledgement failure", err)
	}
	_ = store.Close()
	_ = db.Close()
	reopenedDB, err := auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedDB.Close()
	reopenedStore, err := New(reopenedDB.Database(), root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedStore.Close()
	files, err := reopenedStore.List(ctx, owner)
	if err != nil || len(files) != 1 {
		t.Fatalf("files=%v err=%v", files, err)
	}
	_, blob, err := reopenedStore.Download(ctx, owner, files[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	content, err := io.ReadAll(blob)
	if err != nil || string(content) != "committed-data" {
		t.Fatalf("blob=%q err=%v", content, err)
	}
}

func TestUploadPreCommitFailureLeavesNoMetadataAndRecoveryRemovesOrphan(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	root := filepath.Join(t.TempDir(), "objects")
	users, err := auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = users.Setup(ctx, "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	var owner auth.User
	if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
		t.Fatal(err)
	}
	if err = users.Close(); err != nil {
		t.Fatal(err)
	}

	mode := &atomic.Int32{}
	driverName := "godrop-precommit-error-" + strconv.FormatUint(commitDriverSequence.Add(1), 10)
	sql.Register(driverName, commitFailureDriver{inner: &sqlite.Driver{}, mode: mode})
	db, err := sql.Open(driverName, dbPath)
	if err != nil {
		t.Fatal(err)
	}
	store, err := New(db, root, 1024)
	if err != nil {
		_ = db.Close()
		t.Fatal(err)
	}
	mode.Store(3) // Reservation commit passes; fail metadata commit before SQLite commits.
	if _, err = store.Upload(ctx, owner, "uncommitted.txt", "text/plain", strings.NewReader("orphan-data")); err == nil || !strings.Contains(err.Error(), "injected failure before SQLite commit") {
		t.Fatalf("upload error=%v; expected pre-commit failure", err)
	}
	_ = store.Close()
	_ = db.Close()

	reopenedDB, err := auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedDB.Close()
	if got, err := reopenedDB.Database().QueryContext(ctx, "SELECT id FROM files WHERE owner_id=?", owner.ID); err != nil {
		t.Fatal(err)
	} else {
		defer got.Close()
		if got.Next() {
			t.Fatal("metadata row persisted despite failed SQLite commit")
		}
		if err = got.Err(); err != nil {
			t.Fatal(err)
		}
	}
	reopenedStore, err := New(reopenedDB.Database(), root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer reopenedStore.Close()
	if err = reopenedStore.Recover(ctx, 0); err != nil {
		t.Fatalf("recover orphan: %v", err)
	}
	entries, err := os.ReadDir(root)
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		if isBlobName(entry.Name()) {
			t.Fatalf("orphan blob remains after recovery: %s", entry.Name())
		}
	}
}

func TestUploadAmbiguousCommitAcknowledgementSurvivesReopen(t *testing.T) {
	ctx := context.Background()
	dbPath := filepath.Join(t.TempDir(), "state.db")
	root := filepath.Join(t.TempDir(), "objects")
	users, err := auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	if err = users.Setup(ctx, "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), httptest.NewRecorder()); err != nil {
		t.Fatal(err)
	}
	var owner auth.User
	if err = users.Database().QueryRow("SELECT id,username,role FROM users WHERE username='admin'").Scan(&owner.ID, &owner.Username, &owner.Role); err != nil {
		t.Fatal(err)
	}
	store, err := New(users.Database(), root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	store.afterMetadataCommit = func() error { return errors.New("simulated lost commit acknowledgement") }
	if _, err = store.Upload(ctx, owner, "committed.txt", "text/plain", strings.NewReader("durable-data")); err == nil || !strings.Contains(err.Error(), "simulated lost commit acknowledgement") {
		t.Fatalf("upload error=%v", err)
	}
	if err = users.Close(); err != nil {
		t.Fatal(err)
	}
	users, err = auth.Open(ctx, dbPath, false)
	if err != nil {
		t.Fatal(err)
	}
	defer users.Close()
	reopened, err := New(users.Database(), root, 1024)
	if err != nil {
		t.Fatal(err)
	}
	defer reopened.Close()
	files, err := reopened.List(ctx, owner)
	if err != nil || len(files) != 1 {
		t.Fatalf("committed record after reopen: files=%v err=%v", files, err)
	}
	f, blob, err := reopened.Download(ctx, owner, files[0].ID)
	if err != nil {
		t.Fatal(err)
	}
	defer blob.Close()
	content, err := io.ReadAll(blob)
	if err != nil || string(content) != "durable-data" {
		t.Fatalf("content=%q err=%v", content, err)
	}
	sum := sha256.Sum256(content)
	if f.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatalf("checksum=%s want=%x", f.SHA256, sum)
	}
	var reservations int
	if err = users.Database().QueryRow("SELECT count(*) FROM upload_reservations").Scan(&reservations); err != nil || reservations != 0 {
		t.Fatalf("reservations=%d err=%v", reservations, err)
	}
}

func TestQuotaConcurrentReservations(t *testing.T) {
	store, _, owner := fixture(t, 10)
	if err := store.SetQuota(context.Background(), owner.ID, 10); err != nil {
		t.Fatal(err)
	}
	gate := make(chan struct{})
	started := make(chan struct{}, 2)
	results := make(chan error, 2)
	for i := 0; i < 2; i++ {
		go func(i int) {
			_, err := store.Upload(context.Background(), owner, fmt.Sprintf("%d.bin", i), "application/octet-stream", &gateReader{started: started, gate: gate})
			results <- err
		}(i)
	}
	<-started
	first := <-results
	close(gate)
	second := <-results
	passed, rejected := 0, 0
	for _, err := range []error{first, second} {
		if err == nil {
			passed++
		} else {
			rejected++
		}
	}
	if passed != 1 || rejected != 1 {
		t.Fatalf("successful=%d rejected=%d", passed, rejected)
	}
	used, reserved, quota, err := store.Usage(context.Background(), owner.ID)
	if err != nil || used != 10 || reserved != 0 || quota != 10 {
		t.Fatalf("used=%d reserved=%d quota=%d err=%v", used, reserved, quota, err)
	}
	if _, err = store.Upload(context.Background(), owner, "extra.bin", "application/octet-stream", strings.NewReader("x")); err == nil {
		t.Fatal("upload beyond quota accepted")
	}
}

type gateReader struct {
	once    sync.Once
	started chan<- struct{}
	gate    <-chan struct{}
}

func (r *gateReader) Read(p []byte) (int, error) {
	r.once.Do(func() { r.started <- struct{}{}; <-r.gate })
	return copy(p, "0123456789"), io.EOF
}

func TestStreamingUploadMetadataAndOwnerIsolation(t *testing.T) {
	store, users, owner := fixture(t, 1024)
	body := strings.Repeat("stream-me-", 100)
	f, err := store.Upload(context.Background(), owner, "notes.txt", "text/plain", strings.NewReader(body))
	if err != nil {
		t.Fatal(err)
	}
	want := sha256.Sum256([]byte(body))
	if f.Size != int64(len(body)) || f.SHA256 != hex.EncodeToString(want[:]) {
		t.Fatalf("metadata mismatch: %+v", f)
	}
	files, err := store.List(context.Background(), owner)
	if err != nil || len(files) != 1 || files[0].ID != f.ID {
		t.Fatalf("list=%+v err=%v", files, err)
	}
	var otherID int64
	if _, err = users.Database().Exec("INSERT INTO users(username,password_hash,role,created_at) VALUES('other','x','user',1)"); err != nil {
		t.Fatal(err)
	}
	if err = users.Database().QueryRow("SELECT id FROM users WHERE username='other'").Scan(&otherID); err != nil {
		t.Fatal(err)
	}
	if _, _, err = store.Download(context.Background(), auth.User{ID: otherID}, f.ID); err == nil {
		t.Fatal("cross-user download allowed")
	}
	download, fh, err := store.Download(context.Background(), owner, f.ID)
	if err != nil {
		t.Fatal(err)
	}
	defer fh.Close()
	if download.Name != f.Name {
		t.Fatalf("download name=%q", download.Name)
	}
	got := make([]byte, len(body))
	if _, err = fh.Read(got); err != nil {
		t.Fatal(err)
	}
	if string(got) != body {
		t.Fatal("download content mismatch")
	}
}

func TestUploadRejectsOversizeAndHostileNames(t *testing.T) {
	store, _, owner := fixture(t, 8)
	if _, err := store.Upload(context.Background(), owner, "oversize.bin", "application/octet-stream", strings.NewReader("123456789")); err == nil {
		t.Fatal("oversize upload accepted")
	}
	for _, name := range []string{"../escape", "..\\escape", "bad\x00name", "line\nname"} {
		if _, err := store.Upload(context.Background(), owner, name, "text/plain", strings.NewReader("x")); err == nil {
			t.Errorf("filename %q accepted", name)
		}
	}
	entries, err := os.ReadDir(store.root)
	if err != nil {
		t.Fatal(err)
	}
	if len(entries) != 0 {
		t.Fatalf("failed upload left artifacts: %v", entries)
	}
}

func TestHTTPUploadListRangeAndAuthorization(t *testing.T) {
	store, users, owner := fixture(t, 1024)
	mux := http.NewServeMux()
	Register(mux, store, users)
	setup, err := users.SetupRequired(context.Background())
	if err != nil || setup {
		t.Fatalf("setupRequired=%v err=%v", setup, err)
	}
	var tokenHash []byte
	_ = tokenHash
	login := httptest.NewRecorder()
	if err := users.Login(context.Background(), "admin", "correct horse battery staple", httptest.NewRequest("POST", "/", nil), login); err != nil {
		t.Fatal(err)
	}
	var session, csrf *http.Cookie
	for _, c := range login.Result().Cookies() {
		if c.Name == "godrop_session" {
			session = c
		}
		if c.Name == "godrop_csrf" {
			csrf = c
		}
	}
	unauth := httptest.NewRecorder()
	mux.ServeHTTP(unauth, httptest.NewRequest("GET", "/api/v1/files", nil))
	if unauth.Code != 401 {
		t.Fatalf("unauth list status=%d", unauth.Code)
	}
	cookie := session.Name + "=" + session.Value + "; " + csrf.Name + "=" + csrf.Value
	up := httptest.NewRequest("POST", "/api/v1/files/upload", strings.NewReader("--b\r\nContent-Disposition: form-data; name=\"file\"; filename=\"hello.txt\"\r\nContent-Type: text/plain\r\n\r\nhello world\r\n--b--\r\n"))
	up.Header.Set("Content-Type", "multipart/form-data; boundary=b")
	up.Header.Set("Cookie", cookie)
	up.Header.Set("X-CSRF-Token", csrf.Value)
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, up)
	if w.Code != 201 {
		t.Fatalf("upload status=%d %s", w.Code, w.Body.String())
	}
	var result File
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	list := httptest.NewRequest("GET", "/api/v1/files", nil)
	list.AddCookie(session)
	lw := httptest.NewRecorder()
	mux.ServeHTTP(lw, list)
	if lw.Code != 200 || !strings.Contains(lw.Body.String(), "hello.txt") {
		t.Fatalf("list status=%d body=%s", lw.Code, lw.Body.String())
	}
	dl := httptest.NewRequest("GET", "/api/v1/files/"+strconv.FormatInt(result.ID, 10)+"/download", nil)
	dl.AddCookie(session)
	dl.Header.Set("Range", "bytes=0-4")
	dw := httptest.NewRecorder()
	mux.ServeHTTP(dw, dl)
	if dw.Code != 206 || dw.Body.String() != "hello" {
		t.Fatalf("range status=%d body=%q", dw.Code, dw.Body.String())
	}
	_ = owner
}

package storage

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/0xyz-exe/godrop/internal/auth"
)

var validName = regexp.MustCompile(`^[^/\\\x00-\x1f\x7f]+$`)

type File struct {
	ID        int64  `json:"id"`
	Name      string `json:"name"`
	Size      int64  `json:"size"`
	SHA256    string `json:"sha256"`
	CreatedAt int64  `json:"created_at"`
}

const reservationTTL = 24 * time.Hour
const reservationHeartbeat = time.Hour

type Store struct {
	db                  *sql.DB
	root                string
	fsRoot              *os.Root
	maxBytes            int64
	leaseTTL            time.Duration
	leaseInterval       time.Duration
	afterStage          func(string)
	afterPublish        func(string)
	afterMetadata       func(string)
	stageSync           func(*os.File) error
	publishLink         func(string, string) error
	afterMetadataCommit func() error
}

func New(db *sql.DB, root string, maxBytes int64) (*Store, error) {
	return newWithLease(db, root, maxBytes, reservationTTL)
}

func newWithLease(db *sql.DB, root string, maxBytes int64, leaseTTL time.Duration) (*Store, error) {
	if db == nil || strings.TrimSpace(root) == "" || maxBytes < 1 || leaseTTL <= 0 {
		return nil, errors.New("database, storage root and positive upload limit are required")
	}
	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, err
	}
	if err = os.MkdirAll(abs, 0700); err != nil {
		return nil, err
	}
	st, err := os.Lstat(abs)
	if err != nil {
		return nil, err
	}
	if !st.IsDir() || st.Mode()&os.ModeSymlink != 0 {
		return nil, errors.New("storage root must be a real directory")
	}
	fsRoot, err := os.OpenRoot(abs)
	if err != nil {
		return nil, fmt.Errorf("open storage root: %w", err)
	}
	s := &Store{db: db, root: abs, fsRoot: fsRoot, maxBytes: maxBytes, leaseTTL: leaseTTL}
	if err = s.migrate(); err != nil {
		_ = fsRoot.Close()
		return nil, fmt.Errorf("storage schema: %w", err)
	}
	if err = s.Recover(context.Background(), leaseTTL); err != nil {
		_ = fsRoot.Close()
		return nil, fmt.Errorf("storage recovery: %w", err)
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.fsRoot.Close()
}

func (s *Store) migrate() error {
	tx, err := s.db.Begin()
	if err != nil {
		return err
	}
	defer tx.Rollback()
	var exists int
	err = tx.QueryRow("SELECT count(*) FROM pragma_table_info('users') WHERE name='quota_bytes'").Scan(&exists)
	if err != nil {
		return err
	}
	if exists == 0 {
		if _, err = tx.Exec("ALTER TABLE users ADD COLUMN quota_bytes INTEGER NOT NULL DEFAULT 1073741824 CHECK(quota_bytes > 0)"); err != nil {
			return err
		}
	}
	if _, err = tx.Exec(`CREATE TABLE IF NOT EXISTS upload_reservations (
		storage_id TEXT PRIMARY KEY, owner_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
		size INTEGER NOT NULL CHECK(size >= 0), created_at INTEGER NOT NULL
	)`); err != nil {
		return err
	}
	if _, err = tx.Exec("CREATE INDEX IF NOT EXISTS upload_reservations_owner_idx ON upload_reservations(owner_id)"); err != nil {
		return err
	}
	return tx.Commit()
}

// Recover removes expired reservations and old, exact-format orphan artifacts.
// Call only during startup; concurrent servers must not run cleanup concurrently.
func (s *Store) Recover(ctx context.Context, grace time.Duration) error {
	if grace < 0 {
		return errors.New("recovery grace period cannot be negative")
	}
	cutoff := time.Now().Add(-grace)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	// A write transaction serializes cleanup with reservations and heartbeats across processes.
	if _, err = tx.ExecContext(ctx, "DELETE FROM upload_reservations WHERE created_at < ?", cutoff.Unix()); err != nil {
		return err
	}
	dir, err := s.fsRoot.Open(".")
	if err != nil {
		return err
	}
	entries, err := dir.ReadDir(-1)
	closeErr := dir.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	for _, entry := range entries {
		name := entry.Name()
		if !entry.Type().IsRegular() {
			continue
		}
		st, err := entry.Info()
		if err != nil {
			return err
		}
		if st.ModTime().After(cutoff) {
			continue
		}
		if isStagingName(name) {
			sid := strings.TrimSuffix(strings.TrimPrefix(name, "."), ".upload")
			var active int
			if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM upload_reservations WHERE storage_id=?", sid).Scan(&active); err != nil {
				return err
			}
			if active != 0 {
				continue
			}
			if err = s.fsRoot.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
			continue
		}
		if !isBlobName(name) {
			continue
		}
		sid := strings.TrimSuffix(name, ".blob")
		var active, referenced int
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM upload_reservations WHERE storage_id=?", sid).Scan(&active); err != nil {
			return err
		}
		if active != 0 {
			continue
		}
		if err = tx.QueryRowContext(ctx, "SELECT count(*) FROM files WHERE storage_id=?", sid).Scan(&referenced); err != nil {
			return err
		}
		if referenced == 0 {
			if err = s.fsRoot.Remove(name); err != nil && !errors.Is(err, os.ErrNotExist) {
				return err
			}
		}
	}
	return tx.Commit()
}

func isStagingName(name string) bool {
	return strings.HasPrefix(name, ".") && strings.HasSuffix(name, ".upload") && isHexID(strings.TrimSuffix(strings.TrimPrefix(name, "."), ".upload"))
}
func isBlobName(name string) bool {
	return strings.HasSuffix(name, ".blob") && isHexID(strings.TrimSuffix(name, ".blob"))
}
func isHexID(id string) bool {
	if len(id) != 32 {
		return false
	}
	for _, r := range id {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return false
		}
	}
	return true
}

func (s *Store) SetQuota(ctx context.Context, userID, bytes int64) error {
	if userID < 1 || bytes < 1 {
		return errors.New("user ID and positive quota are required")
	}
	result, err := s.db.ExecContext(ctx, "UPDATE users SET quota_bytes=? WHERE id=?", bytes, userID)
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err == nil && n == 0 {
		return sql.ErrNoRows
	}
	return err
}

func (s *Store) Usage(ctx context.Context, userID int64) (used, reserved, quota int64, err error) {
	err = s.db.QueryRowContext(ctx, `SELECT u.quota_bytes,
		COALESCE((SELECT sum(size) FROM files WHERE owner_id=u.id),0),
		COALESCE((SELECT sum(size) FROM upload_reservations WHERE owner_id=u.id),0)
		FROM users u WHERE u.id=?`, userID).Scan(&quota, &used, &reserved)
	return
}

func (s *Store) reserve(ctx context.Context, ownerID int64, storageID string) (int64, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	var quota, used, reserved int64
	if err = tx.QueryRowContext(ctx, "SELECT quota_bytes FROM users WHERE id=?", ownerID).Scan(&quota); err != nil {
		return 0, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(sum(size),0) FROM files WHERE owner_id=?", ownerID).Scan(&used); err != nil {
		return 0, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM upload_reservations WHERE created_at < ?", time.Now().Add(-s.leaseTTL).Unix()); err != nil {
		return 0, err
	}
	if err = tx.QueryRowContext(ctx, "SELECT COALESCE(sum(size),0) FROM upload_reservations WHERE owner_id=?", ownerID).Scan(&reserved); err != nil {
		return 0, err
	}
	if used < 0 || reserved < 0 || used > quota || reserved > quota-used {
		return 0, errors.New("storage quota exceeded")
	}
	available := quota - used - reserved
	limit := s.maxBytes
	if available < limit {
		limit = available
	}
	if limit <= 0 {
		return 0, errors.New("storage quota exceeded")
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO upload_reservations(storage_id,owner_id,size,created_at) VALUES(?,?,?,?)", storageID, ownerID, limit, time.Now().Unix()); err != nil {
		return 0, err
	}
	if err = tx.Commit(); err != nil {
		return 0, err
	}
	return limit, nil
}

func (s *Store) heartbeatReservation(ctx context.Context, storageID string) error {
	interval := s.leaseInterval
	if interval <= 0 {
		interval = reservationHeartbeat
	}
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return nil
		case <-ticker.C:
			result, err := s.db.ExecContext(ctx, "UPDATE upload_reservations SET created_at=? WHERE storage_id=?", time.Now().Unix(), storageID)
			if err != nil {
				return fmt.Errorf("refresh upload reservation: %w", err)
			}
			if n, err := result.RowsAffected(); err != nil || n != 1 {
				if err != nil {
					return fmt.Errorf("verify upload reservation: %w", err)
				}
				return errors.New("upload reservation was lost")
			}
		}
	}
}

func (s *Store) release(ctx context.Context, storageID string) error {
	_, err := s.db.ExecContext(ctx, "DELETE FROM upload_reservations WHERE storage_id=?", storageID)
	return err
}

func (s *Store) Upload(ctx context.Context, owner auth.User, name, contentType string, src io.Reader) (File, error) {
	return s.upload(ctx, owner, name, contentType, src)
}

func (s *Store) upload(ctx context.Context, owner auth.User, name, contentType string, src io.Reader) (File, error) {
	name = strings.TrimSpace(name)
	if owner.ID < 1 || len(name) < 1 || len(name) > 255 || !validName.MatchString(name) {
		return File{}, errors.New("invalid owner or filename")
	}
	if src == nil {
		return File{}, errors.New("upload body is required")
	}
	var exists int
	if err := s.db.QueryRowContext(ctx, "SELECT 1 FROM users WHERE id=?", owner.ID).Scan(&exists); err != nil {
		return File{}, errors.New("owner does not exist")
	}
	var idBytes [16]byte
	if _, err := rand.Read(idBytes[:]); err != nil {
		return File{}, err
	}
	storageID := hex.EncodeToString(idBytes[:])
	limit, err := s.reserve(ctx, owner.ID, storageID)
	if err != nil {
		return File{}, err
	}
	defer func() { _ = s.release(context.Background(), storageID) }()
	uploadCtx, cancelUpload := context.WithCancel(ctx)
	defer cancelUpload()
	heartbeatErr := make(chan error, 1)
	go func() {
		err := s.heartbeatReservation(uploadCtx, storageID)
		if err != nil {
			heartbeatErr <- err
			cancelUpload()
		}
	}()
	if closer, ok := src.(io.Closer); ok {
		closed := make(chan struct{})
		defer close(closed)
		go func() {
			select {
			case <-uploadCtx.Done():
				_ = closer.Close()
			case <-closed:
			}
		}()
	}
	tmpName := "." + storageID + ".upload"
	tmp, err := s.fsRoot.OpenFile(tmpName, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return File{}, err
	}
	published := false
	defer func() {
		if !published {
			_ = s.fsRoot.Remove(tmpName)
		}
	}()
	h := sha256.New()
	n, copyErr := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(src, limit+1))
	if copyErr != nil {
		_ = tmp.Close()
		select {
		case heartbeatFailure := <-heartbeatErr:
			return File{}, heartbeatFailure
		default:
		}
		if ctxErr := uploadCtx.Err(); ctxErr != nil {
			return File{}, ctxErr
		}
		return File{}, copyErr
	}
	if err = uploadCtx.Err(); err != nil {
		_ = tmp.Close()
		select {
		case heartbeatFailure := <-heartbeatErr:
			return File{}, heartbeatFailure
		default:
			return File{}, err
		}
	}
	if n > limit {
		_ = tmp.Close()
		return File{}, fmt.Errorf("upload exceeds %d-byte limit", limit)
	}
	if s.afterStage != nil {
		s.afterStage(filepath.Join(s.root, tmpName))
	}
	if s.stageSync != nil {
		err = s.stageSync(tmp)
	} else {
		err = tmp.Sync()
	}
	if err != nil {
		_ = tmp.Close()
		return File{}, err
	}
	if err = tmp.Close(); err != nil {
		return File{}, err
	}
	finalName := storageID + ".blob"
	if s.publishLink != nil {
		err = s.publishLink(filepath.Join(s.root, tmpName), filepath.Join(s.root, finalName))
	} else {
		err = s.fsRoot.Link(tmpName, finalName)
	}
	if err != nil {
		return File{}, fmt.Errorf("publish upload: %w", err)
	}
	if err = s.fsRoot.Remove(tmpName); err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	finalPath := filepath.Join(s.root, finalName)
	published = true
	if s.afterPublish != nil {
		s.afterPublish(finalPath)
	}
	checksum := hex.EncodeToString(h.Sum(nil))
	created := time.Now().Unix()
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "INSERT INTO files(owner_id,name,storage_id,size,sha256,created_at) VALUES(?,?,?,?,?,?)", owner.ID, name, storageID, n, checksum, created)
	if err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	fileID, err := res.LastInsertId()
	if err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	if _, err = tx.ExecContext(ctx, "INSERT INTO audit_events(user_id,event,created_at) VALUES(?,?,?)", owner.ID, "file_uploaded", created); err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	if _, err = tx.ExecContext(ctx, "DELETE FROM upload_reservations WHERE storage_id=?", storageID); err != nil {
		_ = s.fsRoot.Remove(finalName)
		return File{}, err
	}
	if err = tx.Commit(); err != nil {
		// Commit outcome can be ambiguous; preserve the object for reconciliation.
		return File{}, err
	}
	if s.afterMetadataCommit != nil {
		if err = s.afterMetadataCommit(); err != nil {
			return File{}, fmt.Errorf("metadata commit confirmation: %w", err)
		}
	}
	if s.afterMetadata != nil {
		s.afterMetadata(finalPath)
	}
	return File{ID: fileID, Name: name, Size: n, SHA256: checksum, CreatedAt: created}, nil
}

func (s *Store) List(ctx context.Context, owner auth.User) ([]File, error) {
	rows, err := s.db.QueryContext(ctx, "SELECT id,name,size,sha256,created_at FROM files WHERE owner_id=? ORDER BY created_at DESC,id DESC", owner.ID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	files := []File{}
	for rows.Next() {
		var f File
		if err = rows.Scan(&f.ID, &f.Name, &f.Size, &f.SHA256, &f.CreatedAt); err != nil {
			return nil, err
		}
		files = append(files, f)
	}
	return files, rows.Err()
}

func (s *Store) Download(ctx context.Context, owner auth.User, id int64) (File, *os.File, error) {
	var f File
	var storageID string
	err := s.db.QueryRowContext(ctx, "SELECT id,name,size,sha256,created_at,storage_id FROM files WHERE id=? AND owner_id=?", id, owner.ID).Scan(&f.ID, &f.Name, &f.Size, &f.SHA256, &f.CreatedAt, &storageID)
	if err != nil {
		return File{}, nil, err
	}
	if len(storageID) != 32 {
		return File{}, nil, errors.New("invalid storage identifier")
	}
	for _, r := range storageID {
		if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f') {
			return File{}, nil, errors.New("invalid storage identifier")
		}
	}
	objectName := storageID + ".blob"
	st, err := s.fsRoot.Lstat(objectName)
	if err != nil {
		return File{}, nil, err
	}
	if !st.Mode().IsRegular() || st.Mode()&os.ModeSymlink != 0 {
		return File{}, nil, errors.New("stored object is not a regular file")
	}
	fh, err := s.fsRoot.Open(objectName)
	if err != nil {
		return File{}, nil, err
	}
	return f, fh, nil
}

func Register(mux *http.ServeMux, store *Store, users *auth.Store) {
	authenticated := func(next http.HandlerFunc) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			u, ok := users.Authenticate(r)
			if !ok {
				http.Error(w, "authentication required", http.StatusUnauthorized)
				return
			}
			next(w, r.WithContext(context.WithValue(r.Context(), fileUserKey{}, u)))
		})
	}
	mux.Handle("GET /api/v1/files", authenticated(func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(fileUserKey{}).(auth.User)
		files, err := store.List(r.Context(), u)
		if err != nil {
			http.Error(w, "internal error", 500)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		_ = json.NewEncoder(w).Encode(files)
	}))
	mux.Handle("POST /api/v1/files/upload", authenticated(func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(fileUserKey{}).(auth.User)
		if !users.CSRFValid(r) {
			http.Error(w, "csrf check failed", 403)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, store.maxBytes+(1<<20))
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			http.Error(w, "invalid multipart upload", 400)
			return
		}
		defer r.MultipartForm.RemoveAll()
		file, header, err := r.FormFile("file")
		if err != nil {
			http.Error(w, "file field is required", 400)
			return
		}
		defer file.Close()
		out, err := store.Upload(r.Context(), u, header.Filename, header.Header.Get("Content-Type"), file)
		if err != nil {
			http.Error(w, "upload failed", 400)
			return
		}
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		w.WriteHeader(http.StatusCreated)
		_ = json.NewEncoder(w).Encode(out)
	}))
	mux.Handle("GET /api/v1/files/{id}/download", authenticated(func(w http.ResponseWriter, r *http.Request) {
		u := r.Context().Value(fileUserKey{}).(auth.User)
		id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
		if err != nil || id < 1 {
			http.NotFound(w, r)
			return
		}
		f, fh, err := store.Download(r.Context(), u, id)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer fh.Close()
		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": f.Name}))
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("ETag", `"`+f.SHA256+`"`)
		http.ServeContent(w, r, f.Name, time.Unix(f.CreatedAt, 0), fh)
	}))
}

type fileUserKey struct{}

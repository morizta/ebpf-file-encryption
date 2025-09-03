package main

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/hanwen/go-fuse/v2/fs"
	"github.com/hanwen/go-fuse/v2/fuse"
)

const (
	encryptionKey = "mysecretkey12345" // 16 bytes for AES-128
	magicHeader   = "TAKAKRYPT"        // 9 bytes magic header
	backingDir    = "/tmp/encrypted-storage"
)

// EncryptedFS implements transparent encryption
type EncryptedFS struct {
	fs.Inode
}

var _ = (fs.InodeEmbedder)((*EncryptedFS)(nil))
var _ = (fs.NodeCreater)((*EncryptedFS)(nil))
var _ = (fs.NodeLookuper)((*EncryptedFS)(nil))

func (n *EncryptedFS) OnAdd(ctx context.Context) {
	fmt.Println("🔐 Encrypted filesystem mounted successfully")
}

// Lookup handles file lookups
func (n *EncryptedFS) Lookup(ctx context.Context, name string, out *fuse.EntryOut) (*fs.Inode, syscall.Errno) {
	backingPath := filepath.Join(backingDir, name)
	
	var st syscall.Stat_t
	if err := syscall.Stat(backingPath, &st); err != nil {
		return nil, fs.ToErrno(err)
	}
	
	out.FromStat(&st)
	
	child := &EncryptedFile{
		name:    name,
		backing: backingPath,
	}
	
	return n.NewInode(ctx, child, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	}), 0
}

// Create handles file creation
func (n *EncryptedFS) Create(ctx context.Context, name string, flags uint32, mode uint32, out *fuse.EntryOut) (inode *fs.Inode, fh fs.FileHandle, fuseFlags uint32, errno syscall.Errno) {
	backingPath := filepath.Join(backingDir, name)
	
	// Create the backing file
	f, err := os.OpenFile(backingPath, int(flags)|os.O_CREATE, os.FileMode(mode))
	if err != nil {
		return nil, nil, 0, fs.ToErrno(err)
	}
	
	var st syscall.Stat_t
	if err := syscall.Fstat(int(f.Fd()), &st); err != nil {
		f.Close()
		return nil, nil, 0, fs.ToErrno(err)
	}
	
	out.FromStat(&st)
	
	child := &EncryptedFile{
		name:    name,
		backing: backingPath,
	}
	
	inode = n.NewInode(ctx, child, fs.StableAttr{
		Mode: st.Mode,
		Ino:  st.Ino,
	})
	
	fh = &EncryptedFileHandle{
		file: f,
		name: name,
	}
	
	return inode, fh, 0, 0
}

// EncryptedFile represents a file in the encrypted filesystem
type EncryptedFile struct {
	fs.Inode
	name    string
	backing string
}

var _ = (fs.NodeOpener)((*EncryptedFile)(nil))

// Open handles file opening
func (f *EncryptedFile) Open(ctx context.Context, flags uint32) (fs.FileHandle, uint32, syscall.Errno) {
	file, err := os.OpenFile(f.backing, int(flags), 0)
	if err != nil {
		return nil, 0, fs.ToErrno(err)
	}
	
	return &EncryptedFileHandle{
		file: file,
		name: f.name,
	}, 0, 0
}

// EncryptedFileHandle implements the actual file operations with encryption
type EncryptedFileHandle struct {
	file *os.File
	name string
}

var _ = (fs.FileReader)((*EncryptedFileHandle)(nil))
var _ = (fs.FileWriter)((*EncryptedFileHandle)(nil))
var _ = (fs.FileReleaser)((*EncryptedFileHandle)(nil))

// Read handles reading with decryption
func (fh *EncryptedFileHandle) Read(ctx context.Context, dest []byte, off int64) (fuse.ReadResult, syscall.Errno) {
	// Read the entire file first
	data, err := io.ReadAll(fh.file)
	if err != nil {
		return nil, fs.ToErrno(err)
	}
	
	// Check if file is encrypted
	if len(data) >= len(magicHeader) && string(data[:len(magicHeader)]) == magicHeader {
		// File is encrypted, decrypt it
		decrypted, err := decrypt(data)
		if err != nil {
			fmt.Printf("❌ Decryption failed for %s: %v\n", fh.name, err)
			return nil, syscall.EIO
		}
		fmt.Printf("🔓 Decrypted file: %s (%d bytes)\n", fh.name, len(decrypted))
		
		// Return the requested portion
		if off >= int64(len(decrypted)) {
			return fuse.ReadResultData([]byte{}), 0
		}
		end := off + int64(len(dest))
		if end > int64(len(decrypted)) {
			end = int64(len(decrypted))
		}
		return fuse.ReadResultData(decrypted[off:end]), 0
	} else {
		// File is not encrypted, return as-is
		if off >= int64(len(data)) {
			return fuse.ReadResultData([]byte{}), 0
		}
		end := off + int64(len(dest))
		if end > int64(len(data)) {
			end = int64(len(data))
		}
		return fuse.ReadResultData(data[off:end]), 0
	}
}

// Write handles writing with encryption
func (fh *EncryptedFileHandle) Write(ctx context.Context, data []byte, off int64) (uint32, syscall.Errno) {
	// For transparent encryption, we encrypt sensitive files
	shouldEncrypt := strings.Contains(fh.name, "secret") ||
		strings.Contains(fh.name, "key") ||
		strings.Contains(fh.name, "credential") ||
		strings.HasSuffix(fh.name, ".key") ||
		strings.HasSuffix(fh.name, ".conf")
	
	if shouldEncrypt {
		fmt.Printf("🔐 Encrypting file: %s\n", fh.name)
		encrypted, err := encrypt(data)
		if err != nil {
			fmt.Printf("❌ Encryption failed for %s: %v\n", fh.name, err)
			return 0, syscall.EIO
		}
		
		// Truncate and write encrypted data
		if err := fh.file.Truncate(0); err != nil {
			return 0, fs.ToErrno(err)
		}
		if _, err := fh.file.Seek(0, 0); err != nil {
			return 0, fs.ToErrno(err)
		}
		if _, err := fh.file.Write(encrypted); err != nil {
			return 0, fs.ToErrno(err)
		}
		
		fmt.Printf("✅ File encrypted: %s (%d bytes → %d bytes)\n", fh.name, len(data), len(encrypted))
		return uint32(len(data)), 0 // Return original data length
	} else {
		// Regular file, write as-is
		n, err := fh.file.WriteAt(data, off)
		if err != nil {
			return 0, fs.ToErrno(err)
		}
		return uint32(n), 0
	}
}

// Release closes the file handle
func (fh *EncryptedFileHandle) Release(ctx context.Context) syscall.Errno {
	if err := fh.file.Close(); err != nil {
		return fs.ToErrno(err)
	}
	return 0
}

// encrypt encrypts data using AES-GCM
func encrypt(plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher([]byte(encryptionKey))
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	
	ciphertext := gcm.Seal(nil, nonce, plaintext, nil)
	
	// Format: MAGIC + NONCE + CIPHERTEXT
	result := make([]byte, len(magicHeader)+len(nonce)+len(ciphertext))
	copy(result, []byte(magicHeader))
	copy(result[len(magicHeader):], nonce)
	copy(result[len(magicHeader)+len(nonce):], ciphertext)
	
	return result, nil
}

// decrypt decrypts data using AES-GCM
func decrypt(encryptedData []byte) ([]byte, error) {
	if len(encryptedData) < len(magicHeader) {
		return nil, fmt.Errorf("invalid encrypted data")
	}
	
	block, err := aes.NewCipher([]byte(encryptionKey))
	if err != nil {
		return nil, err
	}
	
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	
	nonceSize := gcm.NonceSize()
	if len(encryptedData) < len(magicHeader)+nonceSize {
		return nil, fmt.Errorf("invalid encrypted data format")
	}
	
	nonce := encryptedData[len(magicHeader) : len(magicHeader)+nonceSize]
	ciphertext := encryptedData[len(magicHeader)+nonceSize:]
	
	plaintext, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}
	
	return plaintext, nil
}

func main() {
	fmt.Println("🚀 Starting Takakrypt Transparent Encryption Agent")
	
	// Create backing directory
	if err := os.MkdirAll(backingDir, 0755); err != nil {
		log.Fatalf("❌ Failed to create backing directory: %v", err)
	}
	
	// Create mount point
	mountPoint := "/tmp/encrypted"
	if err := os.MkdirAll(mountPoint, 0755); err != nil {
		log.Fatalf("❌ Failed to create mount point: %v", err)
	}
	
	root := &EncryptedFS{}
	
	opts := &fs.Options{
		MountOptions: fuse.MountOptions{
			AllowOther: true,
			Debug:      false, // Set to true for debugging
		},
	}
	
	fmt.Printf("📁 Mounting encrypted filesystem at: %s\n", mountPoint)
	fmt.Printf("💾 Backing storage at: %s\n", backingDir)
	
	server, err := fs.Mount(mountPoint, root, opts)
	if err != nil {
		log.Fatalf("❌ Mount failed: %v", err)
	}
	
	fmt.Println("✅ Filesystem mounted successfully")
	fmt.Println("🔐 Files with sensitive names will be automatically encrypted:")
	fmt.Println("   - Files containing 'secret', 'key', 'credential'")
	fmt.Println("   - Files with .key, .conf extensions")
	fmt.Println("")
	fmt.Println("💡 Test with: echo 'test data' > /tmp/encrypted/secret.txt")
	fmt.Println("Press Ctrl+C to unmount")
	
	server.Wait()
	fmt.Println("📴 Filesystem unmounted")
}
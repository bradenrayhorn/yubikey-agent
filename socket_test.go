package main

import (
	"net"
	"os"
	"path/filepath"
	"testing"
)

// Keep paths short enough for macOS's Unix socket path limit.
func socketTestDir(t *testing.T) string {
	t.Helper()
	dir, err := os.MkdirTemp("", "yka-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	if err := os.Chmod(dir, 0700); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestListenAgentSocket(t *testing.T) {
	dir := filepath.Join(socketTestDir(t), "private")
	path := filepath.Join(dir, "agent.sock")
	l, err := listenAgentSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	for path, want := range map[string]os.FileMode{dir: 0700, path: 0600} {
		info, err := os.Stat(path)
		if err != nil {
			t.Fatal(err)
		}
		if got := info.Mode().Perm(); got != want {
			t.Errorf("%s permissions = %04o, want %04o", path, got, want)
		}
	}
	c, err := net.Dial("unix", path)
	if err != nil {
		t.Fatal(err)
	}
	c.Close()
}

func TestListenAgentSocketRejectsSharedDirectory(t *testing.T) {
	for _, mode := range []os.FileMode{0755, 0770, 0777} {
		dir := socketTestDir(t)
		if err := os.Chmod(dir, mode); err != nil {
			t.Fatal(err)
		}
		path := filepath.Join(dir, "agent.sock")
		// Validation must happen before removal of an existing socket.
		old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		old.SetUnlinkOnClose(false)
		old.Close()
		if l, err := listenAgentSocket(path); err == nil {
			l.Close()
			t.Fatalf("accepted directory permissions %04o", mode)
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("modified socket in rejected directory: %v", err)
		}
	}
}

func TestListenAgentSocketRejectsSymlinkDirectory(t *testing.T) {
	root := socketTestDir(t)
	target := filepath.Join(root, "private")
	if err := os.Mkdir(target, 0700); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(root, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	if l, err := listenAgentSocket(filepath.Join(link, "agent.sock")); err == nil {
		l.Close()
		t.Fatal("accepted symlink directory")
	}
	if _, err := os.Lstat(filepath.Join(target, "agent.sock")); !os.IsNotExist(err) {
		t.Fatalf("created socket through symlink: %v", err)
	}
}

func TestListenAgentSocketPreservesNonSocket(t *testing.T) {
	for _, symlink := range []bool{false, true} {
		dir := socketTestDir(t)
		path := filepath.Join(dir, "agent.sock")
		if symlink {
			if err := os.Symlink("missing", path); err != nil {
				t.Fatal(err)
			}
		} else if err := os.WriteFile(path, []byte("keep"), 0600); err != nil {
			t.Fatal(err)
		}
		if l, err := listenAgentSocket(path); err == nil {
			l.Close()
			t.Fatal("replaced non-socket")
		}
		if _, err := os.Lstat(path); err != nil {
			t.Fatalf("removed non-socket: %v", err)
		}
	}
}

func TestListenAgentSocketReplacesStaleSocket(t *testing.T) {
	path := filepath.Join(socketTestDir(t), "agent.sock")
	old, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	old.SetUnlinkOnClose(false)
	old.Close()
	l, err := listenAgentSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

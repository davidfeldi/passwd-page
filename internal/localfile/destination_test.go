package localfile

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCleanup(t *testing.T) {
	for _, mode := range []string{"consume failed", "write failed", "replaced", "saved"} {
		t.Run(mode, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "output")
			d, err := Reserve(path)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Reserve(path); err == nil {
				t.Fatal("reserved file overwritten")
			}
			switch mode {
			case "write failed":
				d.file.Close()
				if d.Save([]byte("test")) == nil {
					t.Fatal("failed save acknowledged")
				}
			case "replaced":
				d.file.Close()
				if err := os.Rename(path, path+".old"); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte("test"), 0600); err != nil {
					t.Fatal(err)
				}
			case "saved":
				if err := d.Save([]byte("test")); err != nil {
					t.Fatal(err)
				}
			}
			d.Cleanup()
			data, err := os.ReadFile(path)
			if mode == "replaced" || mode == "saved" {
				if err != nil || string(data) != "test" {
					t.Fatal("expected file was lost")
				}
			} else if !os.IsNotExist(err) {
				t.Fatal("failed export left behind")
			}
		})
	}
}

func TestHardLinkDuringReservation(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "receipt")
	d, err := Reserve(path)
	if err != nil {
		t.Fatal(err)
	}
	defer d.Cleanup()
	other := filepath.Join(dir, "alias")
	if err := os.Link(path, other); err != nil {
		t.Fatal(err)
	}
	if d.Save([]byte("private")) == nil {
		t.Error("wrote through a second name")
	}
	if f, err := OpenRegular(other); err == nil {
		f.Close()
		t.Error("read through a second name")
	}
	if info, err := os.Stat(other); err != nil || info.Size() != 0 {
		t.Fatal("private data written through alias")
	}
}

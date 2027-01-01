//go:build linux

package wireguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRelaxRpFilterOnlyLoosens(t *testing.T) {
	tests := []struct {
		name         string
		before, want map[string]string
	}{
		{
			name:   "CNI turned the filter off",
			before: map[string]string{"all": "0", "default": "2", "wire_kube": "0", "eth0": "2", "lxc1": "0", "cilium_host": "0"},
			want:   map[string]string{"all": "0", "default": "2", "wire_kube": "2", "eth0": "2", "lxc1": "0", "cilium_host": "0"},
		},
		{
			name:   "strict uplink only",
			before: map[string]string{"all": "0", "default": "1", "wire_kube": "0", "eth0": "1", "lxc1": "0"},
			want:   map[string]string{"all": "0", "default": "1", "wire_kube": "2", "eth0": "2", "lxc1": "0"},
		},
		{
			name:   "strict everywhere",
			before: map[string]string{"all": "1", "default": "1", "wire_kube": "1", "eth0": "1", "eth1": "0"},
			want:   map[string]string{"all": "2", "default": "1", "wire_kube": "2", "eth0": "2", "eth1": "0"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			root := t.TempDir()
			for iface, v := range tt.before {
				must(t, os.MkdirAll(filepath.Join(root, iface), 0o755))
				must(t, os.WriteFile(filepath.Join(root, iface, "rp_filter"), []byte(v+"\n"), 0o644))
			}
			must(t, relaxRpFilter(root, "wire_kube"))
			for iface, want := range tt.want {
				got, err := os.ReadFile(filepath.Join(root, iface, "rp_filter"))
				must(t, err)
				if g := strings.TrimSpace(string(got)); g != want {
					t.Errorf("%s = %s, want %s", iface, g, want)
				}
			}
		})
	}
	if err := relaxRpFilter(t.TempDir(), "wire_kube"); err == nil {
		t.Error("a tree without the interface must report an error so the next one is tried")
	}
}

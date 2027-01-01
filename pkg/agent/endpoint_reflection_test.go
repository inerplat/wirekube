package agent

import (
	"context"
	"testing"
	"time"

	"sigs.k8s.io/controller-runtime/pkg/client"

	wirekubev1alpha1 "github.com/inerplat/wirekube/pkg/api/v1alpha1"
	"github.com/inerplat/wirekube/pkg/wireguard"
)

func TestReflectNATEndpointsPortChange(t *testing.T) {
	const published, actual = "198.51.100.9:51822", "198.51.100.9:40123"
	for natType, want := range map[string]string{
		"cone":                 actual,
		"port-restricted-cone": actual,
		"symmetric":            published,
		"":                     published,
	} {
		t.Run(natType, func(t *testing.T) {
			ctx := context.Background()
			a, eng := newPunchAgent(t, "open", punchPeer("p", natType, published))
			eng.stats = []wireguard.PeerStats{{PublicKeyB64: "key-p", ActualEndpoint: actual, LastHandshake: time.Now()}}
			list := &wirekubev1alpha1.WireKubePeerList{}
			if err := a.client.List(ctx, list); err != nil {
				t.Fatal(err)
			}
			a.reflectNATEndpoints(ctx, list)
			got := &wirekubev1alpha1.WireKubePeer{}
			if err := a.client.Get(ctx, client.ObjectKey{Name: "p"}, got); err != nil {
				t.Fatal(err)
			}
			if got.Spec.Endpoint != want {
				t.Errorf("endpoint = %s, want %s", got.Spec.Endpoint, want)
			}
		})
	}
}

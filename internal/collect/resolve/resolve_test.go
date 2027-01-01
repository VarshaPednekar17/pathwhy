package resolve

import (
	"context"
	"reflect"
	"testing"

	"github.com/VarshaPednekar17/pathwhy/internal/sys"
)

func TestLiteralIPPassthrough(t *testing.T) {
	// No exec should be consulted for a literal IP.
	g := Getent{Exec: sys.NewReplay(map[string]sys.Result{})}
	addrs, err := g.Lookup(context.Background(), "10.8.0.20")
	if err != nil || !reflect.DeepEqual(addrs, []string{"10.8.0.20"}) {
		t.Fatalf("literal passthrough = %v, %v", addrs, err)
	}
}

func TestGetentParse(t *testing.T) {
	out := "10.8.0.20       STREAM svc.lab.test\n" +
		"10.8.0.20       DGRAM\n" +
		"10.8.0.20       RAW\n"
	g := Getent{Exec: sys.NewReplay(map[string]sys.Result{
		"getent ahosts svc.lab.test": {Stdout: []byte(out)},
	})}
	addrs, err := g.Lookup(context.Background(), "svc.lab.test")
	if err != nil {
		t.Fatal(err)
	}
	// De-duplicated to a single address despite three socket-type lines.
	if !reflect.DeepEqual(addrs, []string{"10.8.0.20"}) {
		t.Errorf("addrs = %v, want [10.8.0.20]", addrs)
	}
}

func TestGetentNotFound(t *testing.T) {
	g := Getent{Exec: sys.NewReplay(map[string]sys.Result{
		"getent ahosts nope.invalid": {ExitCode: 2},
	})}
	if _, err := g.Lookup(context.Background(), "nope.invalid"); err == nil {
		t.Error("expected error for NXDOMAIN-style exit 2")
	}
}

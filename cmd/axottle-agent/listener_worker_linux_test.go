package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"
)

func TestListenerWorkerReportsBothKernelSocketsToNativeEngine(t *testing.T) {
	if _, err := exec.LookPath("ss"); err != nil {
		t.Skip("requires iproute2")
	}
	a, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer a.Close()
	port := a.Addr().(*net.TCPAddr).Port
	b, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.2:%d", port))
	if err != nil {
		t.Fatal(err)
	}
	defer b.Close()
	accepted := false
	acknowledged := false
	s := nativeEnrollment{AgentID: "ag_demo", Token: "sample-private-enrollment-credential"}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+s.Token {
			w.WriteHeader(401)
			return
		}
		switch {
		case r.Method == "GET":
			fmt.Fprintf(w, `{"id":"00000000000000000000000000000001","job":{"id":"real_job","kind":"listener.inspect","payload":{"axottle_expected_agent_id":"ag_demo","targets":[{"port":%d,"protocol":"tcp"}]}}}`, port)
		case r.URL.Path == "/agent/v1/tasks/real_job/result":
			var v struct {
				Status string
				Result struct {
					Targets []struct {
						Owners []struct {
							PID         int
							Inode       string `json:"socket_inode"`
							Fingerprint string
						}
						Sockets []any
					}
				}
			}
			if json.NewDecoder(r.Body).Decode(&v) != nil || len(v.Result.Targets) != 1 {
				t.Error("invalid result")
				w.WriteHeader(422)
				return
			}
			x := v.Result.Targets[0]
			accepted = v.Status == "succeeded" && len(x.Owners) == 2 && len(x.Sockets) == 2 && x.Owners[0].PID == os.Getpid() && x.Owners[1].PID == os.Getpid() && x.Owners[0].Inode != "" && x.Owners[0].Inode != x.Owners[1].Inode && x.Owners[0].Fingerprint != "" && x.Owners[0].Fingerprint != x.Owners[1].Fingerprint
			if !accepted {
				t.Error("socket owners differ")
				w.WriteHeader(422)
				return
			}
			w.WriteHeader(204)
		case strings.HasSuffix(r.URL.Path, "/ag_demo"):
			var ack struct{ Submitted bool }
			_ = json.NewDecoder(r.Body).Decode(&ack)
			acknowledged = ack.Submitted
			w.WriteHeader(204)
		default:
			t.Error("unexpected request")
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 8*time.Second)
	defer cancel()
	if err := listenerWorkerOnce(ctx, srv.Client(), srv.URL, s); err != nil || !accepted || !acknowledged {
		t.Fatal(err)
	}
}

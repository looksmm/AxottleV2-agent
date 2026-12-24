package main

import (
	"fmt"
	"os"
	"strings"
)

// Only count workers that are still accepting new connections. Draining
// workers can outlive a graceful reload by the duration of a TCP session.
func nginxActiveWorkers(pid int) (map[string]bool, error) {
	children := fmt.Sprintf("/proc/%d/task/%d/children", pid, pid)
	data, err := os.ReadFile(children)
	if err != nil {
		return nil, err
	}
	live := map[string]bool{}
	for _, id := range strings.Fields(string(data)) {
		cmd, err := os.ReadFile("/proc/" + id + "/cmdline")
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if strings.Contains(string(cmd), "nginx: worker process") && !strings.Contains(string(cmd), "shutting down") {
			live[id] = true
		}
	}
	return live, nil
}

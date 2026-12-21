package collect

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// DockerSocket is the default Docker API socket.
var DockerSocket = "/var/run/docker.sock"

// Docker talks to the Docker Engine API over its unix socket, with no SDK.
type Docker struct {
	Socket string
	client *http.Client
}

// NewDocker returns a client, or nil when no socket exists.
func NewDocker(socket string) *Docker {
	if _, err := os.Stat(socket); err != nil {
		return nil
	}
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	return &Docker{Socket: socket, client: &http.Client{Transport: tr, Timeout: 3 * time.Second}}
}

type dockerContainer struct {
	ID     string            `json:"Id"`
	Names  []string          `json:"Names"`
	Image  string            `json:"Image"`
	State  string            `json:"State"`
	Labels map[string]string `json:"Labels"`
	Net    struct {
		Networks map[string]struct {
			IPAddress string `json:"IPAddress"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

// Containers lists running containers with their stack and IPs.
func (d *Docker) Containers() ([]model.Container, error) {
	if d == nil {
		return nil, nil
	}
	resp, err := d.client.Get("http://docker/containers/json")
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("docker api: %s", resp.Status)
	}
	var raw []dockerContainer
	if err := json.NewDecoder(resp.Body).Decode(&raw); err != nil {
		return nil, err
	}
	out := make([]model.Container, 0, len(raw))
	for _, c := range raw {
		name := c.ID[:12]
		if len(c.Names) > 0 {
			name = strings.TrimPrefix(c.Names[0], "/")
		}
		mc := model.Container{ID: c.ID, Name: name, Image: c.Image, State: c.State, Labels: c.Labels, Stack: StackOf(c.Labels)}
		if mc.Stack == "" {
			// Containers on a shared user-defined network form a stack too.
			for n := range c.Net.Networks {
				if n != "bridge" && n != "host" && n != "none" {
					mc.Stack = n
					break
				}
			}
		}
		for _, n := range c.Net.Networks {
			if n.IPAddress != "" {
				mc.IPs = append(mc.IPs, n.IPAddress)
			}
		}
		out = append(out, mc)
	}
	return out, nil
}

// StackOf picks the group a container belongs to from labels Docker,
// Compose and Kubernetes already set.
func StackOf(labels map[string]string) string {
	for _, k := range []string{"com.docker.compose.project", "io.kubernetes.pod.name", "com.docker.stack.namespace"} {
		if v := labels[k]; v != "" {
			return v
		}
	}
	return ""
}

package collect

import (
	"time"

	"github.com/DhruvP2205/ghostline/internal/model"
)

// Collector gathers one full Raw snapshot.
type Collector struct {
	FS     FS
	Docker *Docker
}

// New returns a collector for the live system.
func New() *Collector {
	return &Collector{Docker: NewDocker(DockerSocket)}
}

// Collect reads everything. Errors from optional sources are recorded in
// Raw.Errors instead of failing the scan.
func (c *Collector) Collect() *model.Raw {
	r := &model.Raw{Time: time.Now()}
	r.Processes = c.FS.Processes()
	r.Sockets = c.FS.Sockets(r.Processes)
	r.Cron = c.FS.CronJobs()
	r.Users = c.FS.Users()
	r.SSHKeys = c.FS.SSHKeys(r.Users)
	r.Services = c.FS.Services()
	r.LocalIPs = LocalIPs()
	if c.Docker != nil {
		cs, err := c.Docker.Containers()
		if err != nil {
			r.Errors = append(r.Errors, "docker: "+err.Error())
		}
		r.Containers = cs
	}
	return r
}

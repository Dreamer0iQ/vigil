package web

import (
	"net/http"
	"sort"
	"strings"

	"vigil/internal/core"
)

func (s *Server) handleListCronJobs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	nodeFilter := strings.TrimSpace(q.Get("node"))
	if nodeFilter == "" {
		nodeFilter = strings.TrimSpace(q.Get("node_id"))
	}

	jobs := make([]core.CronJob, 0)
	seenLocalSnap := false
	localNode := s.localNodeID()

	appendJobs := func(defaultNode string, in []core.CronJob) {
		for _, job := range in {
			if strings.TrimSpace(job.NodeID) == "" {
				job.NodeID = defaultNode
			}
			if nodeFilter != "" && job.NodeID != nodeFilter {
				continue
			}
			if job.Command != "" {
				job.Command = s.redact(job.Command)
			}
			if job.RiskReason != "" {
				job.RiskReason = s.redact(job.RiskReason)
			}
			jobs = append(jobs, job)
		}
	}

	if s.deps.Store != nil {
		snaps, err := s.deps.Store.ListLatestNodeSnapshots(r.Context())
		if err != nil {
			writeError(w, http.StatusInternalServerError, s.redact(err.Error()))
			return
		}
		for snapKey, snap := range snaps {
			snapNodeID := strings.TrimSpace(snap.NodeID)
			if snapNodeID == "" {
				snapNodeID = strings.TrimSpace(snapKey)
			}
			if snapNodeID == localNode || snapKey == localNode {
				seenLocalSnap = true
			}
			if nodeFilter != "" && snapNodeID != nodeFilter && snapKey != nodeFilter {
				continue
			}
			appendJobs(snapNodeID, snap.CronJobs)
		}
	}

	if !seenLocalSnap && s.deps.CronFn != nil && (nodeFilter == "" || nodeFilter == localNode) {
		appendJobs(localNode, s.deps.CronFn(r.Context()))
	}

	sort.Slice(jobs, func(i, j int) bool {
		if jobs[i].Suspicious != jobs[j].Suspicious {
			return jobs[i].Suspicious
		}
		if jobs[i].NodeID != jobs[j].NodeID {
			return jobs[i].NodeID < jobs[j].NodeID
		}
		if jobs[i].Kind != jobs[j].Kind {
			return jobs[i].Kind < jobs[j].Kind
		}
		if jobs[i].Source != jobs[j].Source {
			return jobs[i].Source < jobs[j].Source
		}
		return jobs[i].Command < jobs[j].Command
	})

	suspicious := 0
	for _, job := range jobs {
		if job.Suspicious {
			suspicious++
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"cron_jobs":  jobs,
		"total":      len(jobs),
		"suspicious": suspicious,
	})
}

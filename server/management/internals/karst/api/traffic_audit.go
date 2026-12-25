// SPDX-License-Identifier: AGPL-3.0-or-later
// Copyright the Karst contributors.

package api

import (
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/gorilla/mux"
	log "github.com/sirupsen/logrus"

	"github.com/netbirdio/netbird/management/internals/karst/estavellereg"
	"github.com/netbirdio/netbird/management/internals/karst/trafficaudit"
	nbcontext "github.com/netbirdio/netbird/management/server/context"
	"github.com/netbirdio/netbird/management/server/permissions"
	"github.com/netbirdio/netbird/management/server/permissions/modules"
	"github.com/netbirdio/netbird/management/server/permissions/operations"
	"github.com/netbirdio/netbird/shared/management/http/util"
	"github.com/netbirdio/netbird/shared/management/status"
)

const defaultTrafficAuditPage = 200

type trafficAuditReader interface {
	Normalize(trafficaudit.Query) (trafficaudit.Query, error)
	List(context.Context, trafficaudit.Query) ([]trafficaudit.Sample, string, error)
	Coverage(context.Context, trafficaudit.Query, []string) ([]trafficaudit.Coverage, error)
}

type registeredEstavelles interface {
	List(context.Context) ([]estavellereg.StoredEstavelle, error)
}

type trafficAuditGap struct {
	Start   time.Time `json:"start"`
	End     time.Time `json:"end"`
	Reasons []string  `json:"reasons"`
}

type trafficAuditReporter struct {
	ReporterType     string            `json:"reporter_type"`
	ReporterID       string            `json:"reporter_id"`
	FirstWindowStart *time.Time        `json:"first_window_start"`
	LastWindowEnd    *time.Time        `json:"last_window_end"`
	Gaps             []trafficAuditGap `json:"gaps"`
	GapsTruncated    bool              `json:"gaps_truncated"`
}

// Byte counts are decimal strings, as in the usage reports: a JSON number
// loses precision in a browser above 2^53.
type trafficAuditRecord struct {
	Kind         string    `json:"kind"`
	ReporterType string    `json:"reporter_type"`
	ReporterID   string    `json:"reporter_id"`
	NodeID       string    `json:"node_id"`
	WindowStart  time.Time `json:"window_start"`
	WindowEnd    time.Time `json:"window_end"`
	ReceivedAt   time.Time `json:"received_at"`
	BytesIn      string    `json:"bytes_in"`
	BytesOut     string    `json:"bytes_out"`
	// Absent on usage records, which have no destination.
	*trafficAuditDestination
}

type trafficAuditDestination struct {
	IP        string    `json:"destination_ip"`
	Port      uint16    `json:"destination_port"`
	Protocol  uint8     `json:"protocol"`
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	SNIHost   string    `json:"sni_host,omitempty"`
	DNSName   string    `json:"dns_name,omitempty"`
}

type trafficAuditHeader struct {
	Start     time.Time              `json:"start"`
	End       time.Time              `json:"end"`
	Reporters []trafficAuditReporter `json:"reporters"`
}

type trafficAuditPage struct {
	trafficAuditHeader
	Records    []trafficAuditRecord `json:"records"`
	NextCursor string               `json:"next_cursor"`
}

type trafficAuditHandler struct {
	store  trafficAuditReader
	relays registeredEstavelles
	log    auditReader
}

// RegisterTrafficAuditEndpoints mounts reads of traffic audit data (ADR-0082
// §6). It must precede RegisterEndpoints' broad /karst/v1 route, whose
// KarstControl check would admit roles that may not see this data.
func RegisterTrafficAuditEndpoints(router *mux.Router, manager permissions.Manager, store trafficAuditReader, relays registeredEstavelles, auditLog auditReader) {
	h := &trafficAuditHandler{store: store, relays: relays, log: auditLog}
	routes := router.PathPrefix("/karst/v1/traffic-audit").Subrouter()
	routes.Use(trafficAuditAuthorization(manager))
	routes.HandleFunc("", h.list).Methods(http.MethodGet, http.MethodOptions)
	routes.HandleFunc("/export", h.export).Methods(http.MethodGet, http.MethodOptions)
}

func trafficAuditAuthorization(manager permissions.Manager) mux.MiddlewareFunc {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Cache-Control", "no-store")
			if manager == nil {
				util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "traffic audit authorization is not configured"), w)
				return
			}
			user, err := nbcontext.GetUserAuthFromContext(r.Context())
			if err != nil {
				util.WriteError(r.Context(), err, w)
				return
			}
			allowed, ctx, err := manager.ValidateUserPermissions(r.Context(), user.AccountId, user.UserId, modules.TrafficAudit, operations.Read)
			if err != nil {
				util.WriteError(r.Context(), err, w)
				return
			}
			if !allowed {
				util.WriteError(r.Context(), status.Errorf(status.PermissionDenied, "traffic audit permission denied"), w)
				return
			}
			next.ServeHTTP(w, r.WithContext(scopeToAccount(ctx, user.AccountId)))
		})
	}
}

// begin parses a request, loads its coverage and records the read. The audit
// entry is written before any data leaves, and a read that cannot be recorded
// is refused.
func (h *trafficAuditHandler) begin(ctx context.Context, r *http.Request, action, extra string) (trafficaudit.Query, trafficAuditHeader, error) {
	var head trafficAuditHeader
	user, err := nbcontext.GetUserAuthFromContext(ctx)
	if err != nil {
		return trafficaudit.Query{}, head, err
	}
	if h.store == nil || h.relays == nil || h.log == nil {
		return trafficaudit.Query{}, head, status.Errorf(status.PreconditionFailed, "traffic audit or audit storage is not configured")
	}
	values := r.URL.Query()
	start, startErr := time.Parse(time.RFC3339Nano, values.Get("start"))
	end, endErr := time.Parse(time.RFC3339Nano, values.Get("end"))
	if startErr != nil || endErr != nil {
		return trafficaudit.Query{}, head, status.Errorf(status.InvalidArgument, "start and end must each be an RFC3339 timestamp")
	}
	destination, port, err := trafficAuditDestinationFilter(values)
	if err != nil {
		return trafficaudit.Query{}, head, err
	}
	q, err := h.store.Normalize(trafficaudit.Query{
		AccountID: user.AccountId, Start: start, End: end,
		NodeID: values.Get("node_id"), ReporterID: values.Get("reporter_id"),
		Kind: values.Get("kind"), DestinationIP: destination, DestinationPort: port,
		SNIHost: strings.ToLower(strings.TrimSuffix(values.Get("sni_host"), ".")),
		DNSName: strings.ToLower(strings.TrimSuffix(values.Get("dns_name"), ".")),
	})
	if err != nil {
		return q, head, trafficAuditError(ctx, err)
	}
	relays, err := h.relays.List(ctx)
	if err != nil {
		return q, head, trafficAuditError(ctx, err)
	}
	registered := make([]string, len(relays))
	for i, relay := range relays {
		registered[i] = relay.ID
	}
	reporters, err := h.store.Coverage(ctx, q, registered)
	if err != nil {
		return q, head, trafficAuditError(ctx, err)
	}
	head = trafficAuditHeader{Start: q.Start, End: q.End, Reporters: make([]trafficAuditReporter, len(reporters))}
	for i, reporter := range reporters {
		gaps := make([]trafficAuditGap, len(reporter.Gaps))
		for j, gap := range reporter.Gaps {
			gaps[j] = trafficAuditGap(gap)
		}
		head.Reporters[i] = trafficAuditReporter{
			ReporterType: string(reporter.Type), ReporterID: reporter.ID, FirstWindowStart: reporter.FirstWindowStart, LastWindowEnd: reporter.LastWindowEnd,
			Gaps: gaps, GapsTruncated: reporter.GapsTruncated,
		}
	}
	detail := fmt.Sprintf("start=%s end=%s node_id=%q reporter_id=%q kind=%q destination_ip=%q destination_port=%d sni_host=%q dns_name=%q%s",
		q.Start.Format(time.RFC3339Nano), q.End.Format(time.RFC3339Nano), q.NodeID, q.ReporterID, q.Kind, q.DestinationIP, q.DestinationPort, q.SNIHost, q.DNSName, extra)
	if _, err := h.log.Append(ctx, user.UserId, action, "traffic-audit", detail); err != nil {
		log.WithContext(ctx).WithError(err).Error("karst: recording a traffic audit read")
		return q, head, status.Errorf(status.Internal, "could not record the traffic audit read")
	}
	return q, head, nil
}

// trafficAuditDestinationFilter reads the filters that would otherwise match
// nothing when written differently from how the store writes them.
func trafficAuditDestinationFilter(values url.Values) (string, uint16, error) {
	switch values.Get("kind") {
	case "", trafficaudit.KindEstavelleUsage, trafficaudit.KindAvenUsage, trafficaudit.KindAvenSubnetFlow, trafficaudit.KindAvenExitFlow:
	default:
		return "", 0, status.Errorf(status.InvalidArgument, "kind must be estavelle_usage, aven_usage, aven_subnet_flow or aven_exit_flow")
	}
	var destination string
	if raw := values.Get("destination_ip"); raw != "" {
		address, err := netip.ParseAddr(raw)
		if err != nil || address.Zone() != "" {
			return "", 0, status.Errorf(status.InvalidArgument, "destination_ip must be one IP address")
		}
		destination = address.Unmap().String()
	}
	var port uint64
	if raw := values.Get("destination_port"); raw != "" {
		var err error
		if port, err = strconv.ParseUint(raw, 10, 16); err != nil || port == 0 {
			return "", 0, status.Errorf(status.InvalidArgument, "destination_port must be from 1 to 65535")
		}
	}
	return destination, uint16(port), nil
}

func trafficAuditError(ctx context.Context, err error) error {
	if errors.Is(err, trafficaudit.ErrQuery) {
		return status.Errorf(status.InvalidArgument, "request a nonempty period of at most %d days, with a limit of at most %d and an unmodified cursor", int(trafficaudit.MaxQuerySpan/(24*time.Hour)), trafficaudit.MaxPageSize)
	}
	log.WithContext(ctx).WithError(err).Error("karst: reading traffic audit data")
	return status.Errorf(status.Internal, "could not read traffic audit data")
}

func trafficAuditRecords(samples []trafficaudit.Sample) []trafficAuditRecord {
	records := make([]trafficAuditRecord, len(samples))
	for i, sample := range samples {
		records[i] = trafficAuditRecord{
			Kind: sample.Kind, ReporterType: string(sample.ReporterType()), ReporterID: sample.ReporterID, NodeID: sample.SourceNodeID,
			WindowStart: sample.WindowStart.UTC(), WindowEnd: sample.WindowEnd.UTC(), ReceivedAt: sample.ReceivedAt.UTC(),
			BytesIn: strconv.FormatInt(sample.BytesIn, 10), BytesOut: strconv.FormatInt(sample.BytesOut, 10),
		}
		if sample.FirstSeen != nil && sample.LastSeen != nil {
			records[i].trafficAuditDestination = &trafficAuditDestination{
				IP: sample.DestinationIP, Port: sample.DestinationPort, Protocol: sample.Protocol,
				FirstSeen: sample.FirstSeen.UTC(), LastSeen: sample.LastSeen.UTC(),
				SNIHost: sample.SNIHost, DNSName: sample.DNSName,
			}
		}
	}
	return records
}

func (h *trafficAuditHandler) list(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	limit := defaultTrafficAuditPage
	if raw := r.URL.Query().Get("limit"); raw != "" {
		var err error
		if limit, err = strconv.Atoi(raw); err != nil || limit < 1 || limit > trafficaudit.MaxPageSize {
			util.WriteError(ctx, trafficAuditError(ctx, trafficaudit.ErrQuery), w)
			return
		}
	}
	q, head, err := h.begin(ctx, r, "traffic_audit.query", "")
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	q.Limit, q.Cursor = limit, r.URL.Query().Get("cursor")
	samples, next, err := h.store.List(ctx, q)
	if err != nil {
		util.WriteError(ctx, trafficAuditError(ctx, err), w)
		return
	}
	util.WriteJSONObject(ctx, w, trafficAuditPage{trafficAuditHeader: head, Records: trafficAuditRecords(samples), NextCursor: next})
}

func (h *trafficAuditHandler) export(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	format := r.URL.Query().Get("format")
	if format != "json" && format != "csv" {
		util.WriteError(ctx, status.Errorf(status.InvalidArgument, "format must be json or csv"), w)
		return
	}
	q, head, err := h.begin(ctx, r, "traffic_audit.export", " format="+format)
	if err != nil {
		util.WriteError(ctx, err, w)
		return
	}
	q.Limit = trafficaudit.MaxPageSize
	// Read before the headers are sent, so that the likeliest failure is
	// still a proper error response.
	samples, next, err := h.store.List(ctx, q)
	if err != nil {
		util.WriteError(ctx, trafficAuditError(ctx, err), w)
		return
	}
	w.Header().Set("Content-Disposition", "attachment; filename=karst-traffic-audit."+format)
	write, finish := trafficAuditJSON(w, head)
	if format == "csv" {
		write, finish = trafficAuditCSV(w)
	}
	for {
		if err = write(trafficAuditRecords(samples)); err != nil || next == "" {
			break
		}
		q.Cursor = next
		if samples, next, err = h.store.List(ctx, q); err != nil {
			break
		}
	}
	if err == nil {
		err = finish()
	}
	if err != nil {
		log.WithContext(ctx).WithError(err).Error("karst: traffic audit export stopped part way")
		// Break the connection: ending the response normally would pass a
		// partial file off as a complete one.
		panic(http.ErrAbortHandler)
	}
}

type trafficAuditWriter func([]trafficAuditRecord) error

func trafficAuditCSV(w http.ResponseWriter) (trafficAuditWriter, func() error) {
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	out := csv.NewWriter(w)
	headerErr := out.Write([]string{"kind", "reporter_type", "reporter_id", "node_id", "window_start", "window_end", "received_at", "bytes_in", "bytes_out",
		"destination_ip", "destination_port", "protocol", "first_seen", "last_seen", "sni_host", "dns_name"})
	write := func(records []trafficAuditRecord) error {
		if headerErr != nil {
			return headerErr
		}
		for _, record := range records {
			// Not csvSafe: these are all server-formatted, and quoting an ID
			// that starts with "+" would stop it matching the node's.
			destination := make([]string, 7)
			if d := record.trafficAuditDestination; d != nil {
				destination = []string{d.IP, strconv.Itoa(int(d.Port)), strconv.Itoa(int(d.Protocol)), d.FirstSeen.Format(time.RFC3339Nano), d.LastSeen.Format(time.RFC3339Nano), d.SNIHost, d.DNSName}
			}
			if err := out.Write(append([]string{
				record.Kind, record.ReporterType, record.ReporterID, record.NodeID,
				record.WindowStart.Format(time.RFC3339Nano), record.WindowEnd.Format(time.RFC3339Nano), record.ReceivedAt.Format(time.RFC3339Nano),
				record.BytesIn, record.BytesOut,
			}, destination...)); err != nil {
				return err
			}
		}
		out.Flush()
		return out.Error()
	}
	return write, func() error { return nil }
}

func trafficAuditJSON(w http.ResponseWriter, head trafficAuditHeader) (trafficAuditWriter, func() error) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	prefix, headerErr := json.Marshal(head)
	separator := string(prefix[:max(len(prefix)-1, 0)]) + `,"records":[`
	write := func(records []trafficAuditRecord) error {
		if headerErr != nil {
			return headerErr
		}
		for _, record := range records {
			encoded, err := json.Marshal(record)
			if err != nil {
				return err
			}
			if _, err := fmt.Fprintf(w, "%s%s", separator, encoded); err != nil {
				return err
			}
			separator = ","
		}
		return nil
	}
	return write, func() error {
		if separator != "," {
			if _, err := fmt.Fprint(w, separator); err != nil {
				return err
			}
		}
		_, err := fmt.Fprint(w, "]}")
		return err
	}
}

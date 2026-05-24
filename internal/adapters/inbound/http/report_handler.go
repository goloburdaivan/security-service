package http

import (
	"net/http"
	"security-service/internal/core/domain"
	"security-service/internal/core/services"
	"strconv"
	"time"

	"github.com/gin-gonic/gin"
)

type (
	listVulnerabilitiesResponse struct {
		Vulnerabilities []vulnerabilityResponse `json:"vulnerabilities"`
		NextPageToken   string                  `json:"next_page_token,omitempty"`
	}

	vulnerabilityResponse struct {
		VulnerabilityID  string    `json:"vulnerability_id"`
		ReportName       string    `json:"report_name"`
		Namespace        string    `json:"namespace"`
		WorkloadKind     string    `json:"workload_kind,omitempty"`
		WorkloadName     string    `json:"workload_name,omitempty"`
		ContainerName    string    `json:"container_name,omitempty"`
		ImageName        string    `json:"image_name,omitempty"`
		Severity         string    `json:"severity"`
		PkgName          string    `json:"pkg_name,omitempty"`
		InstalledVersion string    `json:"installed_version,omitempty"`
		FixedVersion     string    `json:"fixed_version,omitempty"`
		Title            string    `json:"title,omitempty"`
		FirstDetectedAt  time.Time `json:"first_detected_at"`
		LastSeenAt       time.Time `json:"last_seen_at"`
		CreatedAt        time.Time `json:"created_at"`
	}

	listReportsResponse struct {
		Reports       []reportResponse `json:"vulnerability_reports"`
		NextPageToken string           `json:"next_page_token,omitempty"`
	}

	reportResponse struct {
		ReportName    string    `json:"report_name"`
		Namespace     string    `json:"namespace"`
		WorkloadKind  string    `json:"workload_kind,omitempty"`
		WorkloadName  string    `json:"workload_name,omitempty"`
		ContainerName string    `json:"container_name,omitempty"`
		ImageName     string    `json:"image_name,omitempty"`
		CriticalCount int       `json:"critical_count"`
		HighCount     int       `json:"high_count"`
		MediumCount   int       `json:"medium_count"`
		LowCount      int       `json:"low_count"`
		LastScanAt    time.Time `json:"last_scan_at"`
		CreatedAt     time.Time `json:"created_at"`
		UpdatedAt     time.Time `json:"updated_at"`
	}
)

type ReportHandler struct {
	service *services.ReportService
}

func NewReportHandler(service *services.ReportService) *ReportHandler {
	return &ReportHandler{service: service}
}

func (h *ReportHandler) ListReports(c *gin.Context) {
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	pageToken := c.Query("page_token")

	filter := domain.ReportFilter{
		Namespace:    c.Query("namespace"),
		WorkloadKind: c.Query("workload_kind"),
		WorkloadName: c.Query("workload_name"),
	}

	reports, nextToken, err := h.service.ListReports(c.Request.Context(), filter, pageSize, pageToken)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	response := listReportsResponse{
		Reports:       make([]reportResponse, 0, len(reports)),
		NextPageToken: nextToken,
	}

	for _, r := range reports {
		response.Reports = append(response.Reports, toReportResponse(r))
	}

	c.JSON(http.StatusOK, response)
}

func (h *ReportHandler) GetReport(c *gin.Context) {
	reportName := c.Param("reportName")

	report, err := h.service.GetReport(c.Request.Context(), reportName)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	if report == nil {
		c.JSON(http.StatusNotFound, gin.H{"error": "report not found"})
		return
	}

	c.JSON(http.StatusOK, toReportResponse(*report))
}

func (h *ReportHandler) ListReportVulnerabilities(c *gin.Context) {
	reportName := c.Param("reportName")
	pageSize, _ := strconv.Atoi(c.DefaultQuery("page_size", "50"))
	pageToken := c.Query("page_token")

	filter := domain.VulnerabilityFilter{
		ReportName: reportName,
		Severity:   c.Query("severity"),
	}

	vulns, nextToken, err := h.service.ListVulnerabilities(c.Request.Context(), filter, pageSize, pageToken)
	if err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{"error": err.Error()})
		return
	}

	response := listVulnerabilitiesResponse{
		Vulnerabilities: make([]vulnerabilityResponse, 0, len(vulns)),
		NextPageToken:   nextToken,
	}

	for _, v := range vulns {
		response.Vulnerabilities = append(response.Vulnerabilities, toVulnerabilityResponse(v))
	}

	c.JSON(http.StatusOK, response)
}

func toVulnerabilityResponse(v domain.Vulnerability) vulnerabilityResponse {
	return vulnerabilityResponse{
		VulnerabilityID:  v.VulnerabilityID,
		ReportName:       v.ReportName,
		Namespace:        v.Namespace,
		WorkloadKind:     v.WorkloadKind,
		WorkloadName:     v.WorkloadName,
		ContainerName:    v.ContainerName,
		ImageName:        v.ImageName,
		Severity:         v.Severity,
		PkgName:          v.PkgName,
		InstalledVersion: v.InstalledVersion,
		FixedVersion:     v.FixedVersion,
		Title:            v.Title,
		FirstDetectedAt:  v.FirstDetectedAt,
		LastSeenAt:       v.LastSeenAt,
		CreatedAt:        v.CreatedAt,
	}
}

func toReportResponse(r domain.VulnerabilityReport) reportResponse {
	return reportResponse{
		ReportName:    r.ReportName,
		Namespace:     r.Namespace,
		WorkloadKind:  r.WorkloadKind,
		WorkloadName:  r.WorkloadName,
		ContainerName: r.ContainerName,
		ImageName:     r.ImageName,
		CriticalCount: r.CriticalCount,
		HighCount:     r.HighCount,
		MediumCount:   r.MediumCount,
		LowCount:      r.LowCount,
		LastScanAt:    r.LastScanAt,
		CreatedAt:     r.CreatedAt,
		UpdatedAt:     r.UpdatedAt,
	}
}

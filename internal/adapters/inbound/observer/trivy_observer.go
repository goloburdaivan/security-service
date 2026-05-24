package observer

import (
	"context"
	"log/slog"
	"security-service/internal/core/domain"
	"security-service/internal/core/services"
	"slices"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/dynamic/dynamicinformer"
	"k8s.io/client-go/tools/cache"
)

var vulnerabilityReportGVR = schema.GroupVersionResource{
	Group:    "aquasecurity.github.io",
	Version:  "v1alpha1",
	Resource: "vulnerabilityreports",
}

type TrivyObserver struct {
	informerFactory dynamicinformer.DynamicSharedInformerFactory
	batcher         *services.VulnerabilityBatcher
}

func NewTrivyObserver(
	dynamicClient dynamic.Interface,
	batcher *services.VulnerabilityBatcher,
) *TrivyObserver {
	factory := dynamicinformer.NewDynamicSharedInformerFactory(dynamicClient, 10*time.Minute)

	observer := &TrivyObserver{
		informerFactory: factory,
		batcher:         batcher,
	}

	observer.registerHandlers()

	return observer
}

func (o *TrivyObserver) registerHandlers() {
	informer := o.informerFactory.ForResource(vulnerabilityReportGVR).Informer()

	_, err := informer.AddEventHandler(cache.ResourceEventHandlerFuncs{
		AddFunc:    o.handleAdd,
		UpdateFunc: o.handleUpdate,
	})

	if err != nil {
		slog.Error("failed to add event handler", "error", err)
	}
}

func (o *TrivyObserver) Start(ctx context.Context) error {
	slog.Info("Starting TrivyObserver")

	o.informerFactory.Start(ctx.Done())

	synced := o.informerFactory.WaitForCacheSync(ctx.Done())
	for gvr, ok := range synced {
		if !ok {
			slog.Error("Failed to sync cache", "resource", gvr.String())
		}
	}

	slog.Info("TrivyObserver cache synced, watching for vulnerability reports")

	<-ctx.Done()
	slog.Info("TrivyObserver stopped")
	return nil
}

func (o *TrivyObserver) Stop() {
	slog.Info("Stopping TrivyObserver")
}

func (o *TrivyObserver) handleAdd(obj interface{}) {
	report, ok := obj.(*unstructured.Unstructured)
	if !ok {
		return
	}

	o.processReport(report, "added")
}

func (o *TrivyObserver) handleUpdate(oldObj, newObj interface{}) {
	report, ok := newObj.(*unstructured.Unstructured)
	if !ok {
		return
	}

	o.processReport(report, "updated")
}

func (o *TrivyObserver) processReport(report *unstructured.Unstructured, action string) {
	labels := report.GetLabels()
	summary := extractSummary(report)

	if summary.Critical == 0 && summary.High == 0 {
		slog.Debug("Skipping report with no critical/high vulnerabilities", "name", report.GetName())
		return
	}

	detailedVulns := extractVulnerabilities(report)

	imageName := ""
	if registry, found, _ := unstructured.NestedString(report.Object, "report", "registry", "server"); found {
		if artifact, found2, _ := unstructured.NestedString(report.Object, "report", "artifact", "repository"); found2 {
			if tag, found3, _ := unstructured.NestedString(report.Object, "report", "artifact", "tag"); found3 {
				imageName = registry + "/" + artifact + ":" + tag
			}
		}
	}

	event := domain.TrivyEvent{
		ReportName:      report.GetName(),
		Namespace:       report.GetNamespace(),
		WorkloadKind:    labels["trivy-operator.resource.kind"],
		WorkloadName:    labels["trivy-operator.resource.name"],
		ContainerName:   labels["trivy-operator.container.name"],
		ImageName:       imageName,
		Critical:        summary.Critical,
		High:            summary.High,
		Medium:          summary.Medium,
		Low:             summary.Low,
		Action:          action,
		Vulnerabilities: detailedVulns,
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	slog.Debug("Processing Trivy report",
		"report", event.ReportName,
		"vulns_count", len(event.Vulnerabilities),
		"critical", event.Critical,
		"high", event.High,
	)

	if err := o.batcher.AddEvent(ctx, event); err != nil {
		slog.Error("Failed to add event to batcher", "error", err, "report", event.ReportName)
	}
}

type VulnerabilitySummary struct {
	Critical int
	High     int
	Medium   int
	Low      int
}

func extractSummary(report *unstructured.Unstructured) VulnerabilitySummary {
	summary := VulnerabilitySummary{}

	reportData, found, err := unstructured.NestedMap(report.Object, "report", "summary")
	if err != nil || !found {
		return summary
	}

	if v, ok := reportData["criticalCount"].(int64); ok {
		summary.Critical = int(v)
	}
	if v, ok := reportData["highCount"].(int64); ok {
		summary.High = int(v)
	}
	if v, ok := reportData["mediumCount"].(int64); ok {
		summary.Medium = int(v)
	}
	if v, ok := reportData["lowCount"].(int64); ok {
		summary.Low = int(v)
	}

	return summary
}

func extractVulnerabilities(report *unstructured.Unstructured) []domain.VulnerabilityDetail {
	var severityWeights = map[string]int{
		"CRITICAL": 3,
		"HIGH":     2,
		"MEDIUM":   1,
		"LOW":      0,
	}

	var details []domain.VulnerabilityDetail

	vulns, found, err := unstructured.NestedSlice(report.Object, "report", "vulnerabilities")
	if err != nil || !found {
		return details
	}

	for _, v := range vulns {
		vulnMap, ok := v.(map[string]interface{})
		if !ok {
			continue
		}

		severity, _ := vulnMap["severity"].(string)

		if severity != "CRITICAL" && severity != "HIGH" {
			continue
		}

		id, _ := vulnMap["vulnerabilityID"].(string)
		pkg, _ := vulnMap["resource"].(string)
		installed, _ := vulnMap["installedVersion"].(string)
		fixed, _ := vulnMap["fixedVersion"].(string)
		title, _ := vulnMap["title"].(string)

		details = append(details, domain.VulnerabilityDetail{
			VulnerabilityID:  id,
			PkgName:          pkg,
			InstalledVersion: installed,
			FixedVersion:     fixed,
			Severity:         severity,
			Title:            title,
		})
	}

	slices.SortFunc(details, func(a, b domain.VulnerabilityDetail) int {
		return severityWeights[b.Severity] - severityWeights[a.Severity]
	})

	return details
}

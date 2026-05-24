package http

import "github.com/gin-gonic/gin"

func NewRouter(reportHandler *ReportHandler) *gin.Engine {
	router := gin.Default()

	v1 := router.Group("/v1")
	{
		v1.GET("/vulnerabilityReports", reportHandler.ListReports)
		v1.GET("/vulnerabilityReports/:reportName", reportHandler.GetReport)
		v1.GET("/vulnerabilityReports/:reportName/vulnerabilities", reportHandler.ListReportVulnerabilities)
	}

	return router
}

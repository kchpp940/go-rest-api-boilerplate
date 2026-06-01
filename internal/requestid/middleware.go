package requestid

import (
	"github.com/gin-gonic/gin"
	"github.com/google/uuid"
)

const (
	HeaderKey  = "X-Request-ID"
	ContextKey = "request_id"
)

func Handler() gin.HandlerFunc {
	return func(c *gin.Context) {
		requestID := c.GetHeader(HeaderKey)
		if requestID == "" {
			requestID = uuid.New().String()
		}
		c.Set(ContextKey, requestID)
		c.Writer.Header().Set(HeaderKey, requestID)
		c.Next()
	}
}

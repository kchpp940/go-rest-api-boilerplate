package health

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"
)

func TestDatabaseChecker_Name(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	assert.NoError(t, err)

	checker := NewDatabaseChecker(db)
	assert.Equal(t, "database", checker.Name())
}

func TestDatabaseChecker_Check_Success(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	assert.NoError(t, err)

	checker := NewDatabaseChecker(db)
	result := checker.Check(context.Background())

	assert.Equal(t, CheckPass, result.Status)
	assert.Contains(t, result.Message, "healthy")
	assert.NotEmpty(t, result.ResponseTime)
}

func TestDatabaseChecker_Check_MultipleRuns(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	assert.NoError(t, err)

	checker := NewDatabaseChecker(db)

	for i := 0; i < 5; i++ {
		result := checker.Check(context.Background())
		assert.Equal(t, CheckPass, result.Status)
		assert.NotEmpty(t, result.ResponseTime)
	}
}

func TestDatabaseChecker_Check_CancelledContext(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	assert.NoError(t, err)

	checker := NewDatabaseChecker(db)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	result := checker.Check(ctx)
	assert.Equal(t, CheckFail, result.Status)
	assert.Contains(t, result.Message, "timed out")
}

func TestDatabaseChecker_Check_ExpiredContext(t *testing.T) {
	db, err := gorm.Open(sqlite.Open(":memory:"), &gorm.Config{})
	assert.NoError(t, err)

	checker := NewDatabaseChecker(db)

	ctx, cancel := context.WithTimeout(context.Background(), 1*time.Nanosecond)
	defer cancel()
	time.Sleep(1 * time.Millisecond)

	result := checker.Check(ctx)
	assert.Equal(t, CheckFail, result.Status)
	assert.Contains(t, result.Message, "timed out")
}

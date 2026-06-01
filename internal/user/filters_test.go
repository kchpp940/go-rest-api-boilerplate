package user

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/stretchr/testify/assert"
)

func TestParseUserFilters(t *testing.T) {
	gin.SetMode(gin.TestMode)

	tests := []struct {
		name     string
		query    string
		expected UserFilterParams
	}{
		{
			name:  "default values",
			query: "",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
				UpdatedFrom: "",
				UpdatedTo:   "",
			},
		},
		{
			name:  "role=user",
			query: "role=user",
			expected: UserFilterParams{
				Role:        "user",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "role=admin",
			query: "role=admin",
			expected: UserFilterParams{
				Role:        "admin",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "role=superadmin",
			query: "role=superadmin",
			expected: UserFilterParams{
				Role:        "superadmin",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "search=john",
			query: "search=john",
			expected: UserFilterParams{
				Role:        "",
				Search:      "john",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "sort=name",
			query: "sort=name",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "name",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "sort=invalid_column",
			query: "sort=invalid_column",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "invalid_column",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "order=asc",
			query: "order=asc",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "asc",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "order=random",
			query: "order=random",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "random",
				CreatedFrom: "",
				CreatedTo:   "",
			},
		},
		{
			name:  "created_from=2025-01-15",
			query: "created_from=2025-01-15",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "2025-01-15",
				CreatedTo:   "",
			},
		},
		{
			name:  "created_to=2025-06-30",
			query: "created_to=2025-06-30",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "2025-06-30",
				UpdatedFrom: "",
				UpdatedTo:   "",
			},
		},
		{
			name:  "updated_from=2025-01-01",
			query: "updated_from=2025-01-01",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
				UpdatedFrom: "2025-01-01",
				UpdatedTo:   "",
			},
		},
		{
			name:  "updated_to=2025-06-30",
			query: "updated_to=2025-06-30",
			expected: UserFilterParams{
				Role:        "",
				Search:      "",
				Sort:        "",
				Order:       "",
				CreatedFrom: "",
				CreatedTo:   "",
				UpdatedFrom: "",
				UpdatedTo:   "2025-06-30",
			},
		},
		{
			name:  "all params together",
			query: "role=admin&search=test&sort=email&order=desc&created_from=2025-01-01&created_to=2025-12-31&updated_from=2025-03-01&updated_to=2025-09-30",
			expected: UserFilterParams{
				Role:        "admin",
				Search:      "test",
				Sort:        "email",
				Order:       "desc",
				CreatedFrom: "2025-01-01",
				CreatedTo:   "2025-12-31",
				UpdatedFrom: "2025-03-01",
				UpdatedTo:   "2025-09-30",
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := httptest.NewRecorder()
			c, _ := gin.CreateTestContext(w)
			c.Request = httptest.NewRequest(http.MethodGet, "/?"+tt.query, nil)

			result := ParseUserFilters(c)

			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestUserFilterParams_Validate(t *testing.T) {
	tests := []struct {
		name           string
		params         UserFilterParams
		expectError    bool
		expectedErr    error
		expectedResult *ValidatedUserFilter
	}{
		{
			name:        "empty params",
			params:      UserFilterParams{},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
				UpdatedFrom: nil,
				UpdatedTo:   nil,
			},
		},
		{
			name:        "valid role=user, valid sort/order",
			params:      UserFilterParams{Role: "user", Sort: "name", Order: "asc"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "user",
				Search:      "",
				Sort:        "name",
				Order:       "asc",
				CreatedFrom: nil,
				CreatedTo:   nil,
			},
		},
		{
			name:        "invalid role=superadmin",
			params:      UserFilterParams{Role: "superadmin"},
			expectError: true,
			expectedErr: ErrInvalidRole,
		},
		{
			name:        "sort=name",
			params:      UserFilterParams{Sort: "name"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "name",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
			},
		},
		{
			name:        "sort=invalid",
			params:      UserFilterParams{Sort: "invalid"},
			expectError: true,
			expectedErr: errors.New("invalid sort field: must be one of name, email, created_at, updated_at"),
		},
		{
			name:        "order=asc",
			params:      UserFilterParams{Order: "asc"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "asc",
				CreatedFrom: nil,
				CreatedTo:   nil,
			},
		},
		{
			name:        "order=invalid",
			params:      UserFilterParams{Order: "invalid"},
			expectError: true,
			expectedErr: errors.New("invalid order: must be asc or desc"),
		},
		{
			name:        "created_from=2025-01-01",
			params:      UserFilterParams{CreatedFrom: "2025-01-01"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: func() *time.Time { t := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				CreatedTo:   nil,
			},
		},
		{
			name:        "created_from=bad-date",
			params:      UserFilterParams{CreatedFrom: "bad-date"},
			expectError: true,
			expectedErr: errors.New("invalid created_from format: expected YYYY-MM-DD or RFC3339"),
		},
		{
			name:        "created_to=2025-12-31",
			params:      UserFilterParams{CreatedTo: "2025-12-31"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   func() *time.Time { t := time.Date(2025, 12, 31, 23, 59, 59, 999999999, time.UTC); return &t }(),
			},
		},
		{
			name:        "created_to RFC3339 keeps exact time",
			params:      UserFilterParams{CreatedTo: "2025-06-15T14:30:00Z"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   func() *time.Time { t := time.Date(2025, 6, 15, 14, 30, 0, 0, time.UTC); return &t }(),
			},
		},
		{
			name:        "created_to=bad-date",
			params:      UserFilterParams{CreatedTo: "bad-date"},
			expectError: true,
			expectedErr: errors.New("invalid created_to format: expected YYYY-MM-DD or RFC3339"),
		},
		{
			name:        "valid date range",
			params:      UserFilterParams{CreatedFrom: "2025-01-01", CreatedTo: "2025-12-31"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: func() *time.Time { t := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				CreatedTo:   func() *time.Time { t := time.Date(2025, 12, 31, 23, 59, 59, 999999999, time.UTC); return &t }(),
			},
		},
		{
			name:        "created_from after created_to",
			params:      UserFilterParams{CreatedFrom: "2025-12-31", CreatedTo: "2025-01-01"},
			expectError: true,
			expectedErr: errors.New("created_from must be before or equal to created_to"),
		},
		{
			name:        "updated_from=2025-01-01 → valid",
			params:      UserFilterParams{UpdatedFrom: "2025-01-01"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
				UpdatedFrom: func() *time.Time { t := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				UpdatedTo:   nil,
			},
		},
		{
			name:        "updated_from=bad-date → error",
			params:      UserFilterParams{UpdatedFrom: "bad-date"},
			expectError: true,
			expectedErr: errors.New("invalid updated_from format: expected YYYY-MM-DD or RFC3339"),
		},
		{
			name:        "updated_to=2025-12-31 → valid, EOD adjusted",
			params:      UserFilterParams{UpdatedTo: "2025-12-31"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
				UpdatedFrom: nil,
				UpdatedTo:   func() *time.Time { t := time.Date(2025, 12, 31, 23, 59, 59, 999999999, time.UTC); return &t }(),
			},
		},
		{
			name:        "updated_to=bad-date → error",
			params:      UserFilterParams{UpdatedTo: "bad-date"},
			expectError: true,
			expectedErr: errors.New("invalid updated_to format: expected YYYY-MM-DD or RFC3339"),
		},
		{
			name:        "updated_to RFC3339 keeps exact time",
			params:      UserFilterParams{UpdatedTo: "2025-06-15T14:30:00Z"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
				UpdatedFrom: nil,
				UpdatedTo:   func() *time.Time { t := time.Date(2025, 6, 15, 14, 30, 0, 0, time.UTC); return &t }(),
			},
		},
		{
			name:        "updated_from after updated_to → error",
			params:      UserFilterParams{UpdatedFrom: "2025-12-31", UpdatedTo: "2025-01-01"},
			expectError: true,
			expectedErr: errors.New("updated_from must be before or equal to updated_to"),
		},
		{
			name:        "valid updated_from and updated_to range → passes",
			params:      UserFilterParams{UpdatedFrom: "2025-01-01", UpdatedTo: "2025-12-31"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
				UpdatedFrom: func() *time.Time { t := time.Date(2025, 1, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				UpdatedTo:   func() *time.Time { t := time.Date(2025, 12, 31, 23, 59, 59, 999999999, time.UTC); return &t }(),
			},
		},
		{
			name:        "search with whitespace gets trimmed",
			params:      UserFilterParams{Search: "  john doe  "},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      "john doe",
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
			},
		},
		{
			name:        "search exceeds 100 characters returns error",
			params:      UserFilterParams{Search: strings.Repeat("a", 101)},
			expectError: true,
			expectedErr: errors.New("search must not exceed 100 characters"),
		},
		{
			name:        "search with only whitespace returns error",
			params:      UserFilterParams{Search: "   "},
			expectError: true,
			expectedErr: errors.New("search must not be blank"),
		},
		{
			name:        "search exactly 100 chars passes",
			params:      UserFilterParams{Search: strings.Repeat("a", 100)},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "",
				Search:      strings.Repeat("a", 100),
				Sort:        "created_at",
				Order:       "desc",
				CreatedFrom: nil,
				CreatedTo:   nil,
			},
		},
		{
			name:        "all valid params combined",
			params:      UserFilterParams{Role: "admin", Search: "  alice  ", Sort: "email", Order: "asc", CreatedFrom: "2025-06-01", CreatedTo: "2025-06-30", UpdatedFrom: "2025-03-01", UpdatedTo: "2025-09-30"},
			expectError: false,
			expectedResult: &ValidatedUserFilter{
				Role:        "admin",
				Search:      "alice",
				Sort:        "email",
				Order:       "asc",
				CreatedFrom: func() *time.Time { t := time.Date(2025, 6, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				CreatedTo:   func() *time.Time { t := time.Date(2025, 6, 30, 23, 59, 59, 999999999, time.UTC); return &t }(),
				UpdatedFrom: func() *time.Time { t := time.Date(2025, 3, 1, 0, 0, 0, 0, time.UTC); return &t }(),
				UpdatedTo:   func() *time.Time { t := time.Date(2025, 9, 30, 23, 59, 59, 999999999, time.UTC); return &t }(),
			},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result, err := tt.params.Validate()

			if tt.expectError {
				assert.Error(t, err)
				if tt.expectedErr != nil {
					assert.Equal(t, tt.expectedErr.Error(), err.Error())
				}
				assert.Nil(t, result)
			} else {
				assert.NoError(t, err)
				assert.NotNil(t, result)
				assert.Equal(t, tt.expectedResult.Role, result.Role)
				assert.Equal(t, tt.expectedResult.Search, result.Search)
				assert.Equal(t, tt.expectedResult.Sort, result.Sort)
				assert.Equal(t, tt.expectedResult.Order, result.Order)
				assert.Equal(t, tt.expectedResult.CreatedFrom, result.CreatedFrom)
				assert.Equal(t, tt.expectedResult.CreatedTo, result.CreatedTo)
				assert.Equal(t, tt.expectedResult.UpdatedFrom, result.UpdatedFrom)
				assert.Equal(t, tt.expectedResult.UpdatedTo, result.UpdatedTo)
			}
		})
	}
}

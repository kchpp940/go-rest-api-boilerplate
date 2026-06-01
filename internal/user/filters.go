package user

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

var (
	validRoles      = []string{RoleUser, RoleAdmin}
	validSortFields = []string{"name", "email", "created_at", "updated_at"}
	validOrders     = []string{"asc", "desc"}
)

var (
	validRoleMap      = sliceToMap(validRoles)
	validSortFieldMap = sliceToMap(validSortFields)
	validOrderMap     = sliceToMap(validOrders)
)

func sliceToMap(slice []string) map[string]bool {
	m := make(map[string]bool, len(slice))
	for _, v := range slice {
		m[v] = true
	}
	return m
}

func copySlice(src []string) []string {
	dst := make([]string, len(src))
	copy(dst, src)
	return dst
}

type UserFilterParams struct {
	Role   string
	Search string
	Sort   string
	Order  string
}

type FilterValidationError struct {
	field        string
	invalidValue string
	validOptions []string
}

func NewFilterValidationError(field, invalidValue string) *FilterValidationError {
	var opts []string
	switch field {
	case "role":
		opts = copySlice(validRoles)
	case "sort":
		opts = copySlice(validSortFields)
	case "order":
		opts = copySlice(validOrders)
	default:
		opts = []string{}
	}
	return &FilterValidationError{
		field:        field,
		invalidValue: invalidValue,
		validOptions: opts,
	}
}

func (e *FilterValidationError) Error() string {
	return fmt.Sprintf("invalid %s '%s', must be one of: %s",
		e.field, e.invalidValue, strings.Join(e.validOptions, ", "))
}

func (e *FilterValidationError) Field() string {
	return e.field
}

func (e *FilterValidationError) InvalidValue() string {
	return e.invalidValue
}

func (e *FilterValidationError) ValidOptions() []string {
	return copySlice(e.validOptions)
}

func ValidateUserFilters(params UserFilterParams) error {
	if params.Role != "" && !validRoleMap[params.Role] {
		return NewFilterValidationError("role", params.Role)
	}

	if !validSortFieldMap[params.Sort] {
		return NewFilterValidationError("sort", params.Sort)
	}

	if !validOrderMap[params.Order] {
		return NewFilterValidationError("order", params.Order)
	}

	return nil
}

func ParseUserFilters(c *gin.Context) (UserFilterParams, error) {
	role := c.Query("role")

	search := c.Query("search")
	if search != "" {
		if utf8.RuneCountInString(search) > 100 {
			search = string([]rune(search)[:100])
		}
		search = strings.TrimSpace(search)
	}

	sort := c.DefaultQuery("sort", "created_at")
	order := c.DefaultQuery("order", "desc")

	params := UserFilterParams{
		Role:   role,
		Search: search,
		Sort:   sort,
		Order:  order,
	}

	if err := ValidateUserFilters(params); err != nil {
		return UserFilterParams{}, err
	}

	return params, nil
}

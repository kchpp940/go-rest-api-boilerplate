package user

import (
	"errors"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/gin-gonic/gin"
)

type UserFilterParams struct {
	Role        string
	Search      string
	Sort        string
	Order       string
	CreatedFrom string
	CreatedTo   string
	UpdatedFrom string
	UpdatedTo   string
}

var (
	validSorts = map[string]bool{
		"name":       true,
		"email":      true,
		"created_at": true,
		"updated_at": true,
	}
	validOrders = map[string]bool{
		"asc":  true,
		"desc": true,
	}
	validRoles = map[string]bool{
		RoleUser:  true,
		RoleAdmin: true,
	}
)

type ValidatedUserFilter struct {
	Role        string
	Search      string
	Sort        string
	Order       string
	CreatedFrom *time.Time
	CreatedTo   *time.Time
	UpdatedFrom *time.Time
	UpdatedTo   *time.Time
}

func (f UserFilterParams) Validate() (*ValidatedUserFilter, error) {
	v := &ValidatedUserFilter{}

	if f.Role != "" {
		if !validRoles[f.Role] {
			return nil, ErrInvalidRole
		}
		v.Role = f.Role
	}

	if f.Search != "" {
		search := strings.TrimSpace(f.Search)
		if search == "" {
			return nil, errors.New("search must not be blank")
		}
		if utf8.RuneCountInString(search) > 100 {
			return nil, errors.New("search must not exceed 100 characters")
		}
		v.Search = search
	}

	sort := f.Sort
	if sort == "" {
		sort = "created_at"
	}
	if !validSorts[sort] {
		return nil, errors.New("invalid sort field: must be one of name, email, created_at, updated_at")
	}
	v.Sort = sort

	order := f.Order
	if order == "" {
		order = "desc"
	}
	if !validOrders[order] {
		return nil, errors.New("invalid order: must be asc or desc")
	}
	v.Order = order

	if f.CreatedFrom != "" {
		t, _, err := parseDateTime(f.CreatedFrom)
		if err != nil {
			return nil, errors.New("invalid created_from format: expected YYYY-MM-DD or RFC3339")
		}
		v.CreatedFrom = &t
	}

	if f.CreatedTo != "" {
		t, isDateOnly, err := parseDateTime(f.CreatedTo)
		if err != nil {
			return nil, errors.New("invalid created_to format: expected YYYY-MM-DD or RFC3339")
		}
		if isDateOnly {
			eod := t.Add(24*time.Hour - time.Nanosecond)
			v.CreatedTo = &eod
		} else {
			v.CreatedTo = &t
		}
	}

	if v.CreatedFrom != nil && v.CreatedTo != nil && v.CreatedFrom.After(*v.CreatedTo) {
		return nil, errors.New("created_from must be before or equal to created_to")
	}

	if f.UpdatedFrom != "" {
		t, _, err := parseDateTime(f.UpdatedFrom)
		if err != nil {
			return nil, errors.New("invalid updated_from format: expected YYYY-MM-DD or RFC3339")
		}
		v.UpdatedFrom = &t
	}

	if f.UpdatedTo != "" {
		t, isDateOnly, err := parseDateTime(f.UpdatedTo)
		if err != nil {
			return nil, errors.New("invalid updated_to format: expected YYYY-MM-DD or RFC3339")
		}
		if isDateOnly {
			eod := t.Add(24*time.Hour - time.Nanosecond)
			v.UpdatedTo = &eod
		} else {
			v.UpdatedTo = &t
		}
	}

	if v.UpdatedFrom != nil && v.UpdatedTo != nil && v.UpdatedFrom.After(*v.UpdatedTo) {
		return nil, errors.New("updated_from must be before or equal to updated_to")
	}

	return v, nil
}

func ParseUserFilters(c *gin.Context) UserFilterParams {
	return UserFilterParams{
		Role:        c.Query("role"),
		Search:      c.Query("search"),
		Sort:        c.Query("sort"),
		Order:       c.Query("order"),
		CreatedFrom: c.Query("created_from"),
		CreatedTo:   c.Query("created_to"),
		UpdatedFrom: c.Query("updated_from"),
		UpdatedTo:   c.Query("updated_to"),
	}
}

func parseDateTime(s string) (time.Time, bool, error) {
	if t, err := time.Parse(time.DateOnly, s); err == nil {
		return t.UTC(), true, nil
	}
	if t, err := time.Parse(time.RFC3339, s); err == nil {
		return t.UTC(), false, nil
	}
	return time.Time{}, false, errors.New("invalid date format")
}

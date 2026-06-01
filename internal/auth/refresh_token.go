package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"time"

	"github.com/google/uuid"
	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrTokenDoesNotBelongToUser = errors.New("token does not belong to user")
	ErrTokenAlreadyUsed         = errors.New("token already used")
)

// RefreshToken represents a refresh token in the database
type RefreshToken struct {
	ID          uuid.UUID `gorm:"type:uuid;primary_key"`
	UserID      uint      `gorm:"not null;index"`
	TokenHash   string    `gorm:"type:varchar(64);not null;index"`
	TokenFamily uuid.UUID `gorm:"type:uuid;not null;index"`
	ExpiresAt   time.Time `gorm:"not null;index"`
	UsedAt      *time.Time
	RevokedAt   *time.Time
	CreatedAt   time.Time `gorm:"default:CURRENT_TIMESTAMP"`
}

// BeforeCreate is a GORM hook that sets the ID and CreatedAt before creating the record
func (rt *RefreshToken) BeforeCreate(tx *gorm.DB) error {
	if rt.ID == uuid.Nil {
		rt.ID = uuid.New()
	}
	if rt.CreatedAt.IsZero() {
		rt.CreatedAt = time.Now()
	}
	return nil
}

// TableName specifies the table name for RefreshToken
func (RefreshToken) TableName() string {
	return "refresh_tokens"
}

// RefreshTokenRepository defines the interface for refresh token operations
type RefreshTokenRepository interface {
	Create(ctx context.Context, token *RefreshToken) error
	FindByTokenHash(ctx context.Context, tokenHash string) (*RefreshToken, error)
	FindByTokenFamily(ctx context.Context, tokenFamily uuid.UUID) ([]*RefreshToken, error)
	MarkAsUsed(ctx context.Context, id uuid.UUID) error
	RevokeTokenFamily(ctx context.Context, tokenFamily uuid.UUID) error
	RevokeByUserID(ctx context.Context, userID uint) error
	DeleteExpired(ctx context.Context) error
	RotateRefreshToken(ctx context.Context, oldTokenHash string, expiresAt time.Time) (*RotateResult, error)
}

type RotateResult struct {
	UserID         uint
	TokenFamily    uuid.UUID
	NewRefreshToken string
}

type refreshTokenRepository struct {
	db *gorm.DB
}

// NewRefreshTokenRepository creates a new refresh token repository
func NewRefreshTokenRepository(db *gorm.DB) RefreshTokenRepository {
	return &refreshTokenRepository{db: db}
}

// HashToken creates a SHA256 hash of the token
func HashToken(token string) string {
	hash := sha256.Sum256([]byte(token))
	return hex.EncodeToString(hash[:])
}

func (r *refreshTokenRepository) Create(ctx context.Context, token *RefreshToken) error {
	return r.db.WithContext(ctx).Create(token).Error
}

func (r *refreshTokenRepository) FindByTokenHash(ctx context.Context, tokenHash string) (*RefreshToken, error) {
	var token RefreshToken
	err := r.db.WithContext(ctx).
		Where("token_hash = ?", tokenHash).
		First(&token).Error
	if err != nil {
		return nil, err
	}
	return &token, nil
}

func (r *refreshTokenRepository) FindByTokenFamily(ctx context.Context, tokenFamily uuid.UUID) ([]*RefreshToken, error) {
	var tokens []*RefreshToken
	err := r.db.WithContext(ctx).
		Where("token_family = ?", tokenFamily).
		Order("created_at DESC").
		Find(&tokens).Error
	if err != nil {
		return nil, err
	}
	return tokens, nil
}

func (r *refreshTokenRepository) MarkAsUsed(ctx context.Context, id uuid.UUID) error {
	now := time.Now()
	result := r.db.WithContext(ctx).
		Model(&RefreshToken{}).
		Where("id = ?", id).
		Where("used_at IS NULL").
		Update("used_at", now)

	if result.Error != nil {
		return result.Error
	}

	if result.RowsAffected == 0 {
		return ErrTokenAlreadyUsed
	}

	return nil
}

func (r *refreshTokenRepository) RevokeTokenFamily(ctx context.Context, tokenFamily uuid.UUID) error {
	now := time.Now()
	return r.db.WithContext(ctx).
		Model(&RefreshToken{}).
		Where("token_family = ?", tokenFamily).
		Where("revoked_at IS NULL").
		Update("revoked_at", now).Error
}

func (r *refreshTokenRepository) RevokeByUserID(ctx context.Context, userID uint) error {
	now := time.Now()
	return r.db.WithContext(ctx).
		Model(&RefreshToken{}).
		Where("user_id = ?", userID).
		Where("revoked_at IS NULL").
		Update("revoked_at", now).Error
}

func (r *refreshTokenRepository) DeleteExpired(ctx context.Context) error {
	return r.db.WithContext(ctx).
		Where("expires_at < ?", time.Now()).
		Delete(&RefreshToken{}).Error
}

func (r *refreshTokenRepository) RotateRefreshToken(ctx context.Context, oldTokenHash string, expiresAt time.Time) (*RotateResult, error) {
	newRefreshToken, err := r.generateRandomToken()
	if err != nil {
		return nil, err
	}
	newTokenHash := HashToken(newRefreshToken)

	tx := r.db.WithContext(ctx).Begin()
	if tx.Error != nil {
		return nil, tx.Error
	}
	defer func() {
		if rc := recover(); rc != nil {
			tx.Rollback()
		}
	}()

	var storedToken RefreshToken
	if err := tx.Clauses(clause.Locking{Strength: "UPDATE"}).
		Where("token_hash = ?", oldTokenHash).
		First(&storedToken).Error; err != nil {
		tx.Rollback()
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrInvalidToken
		}
		return nil, err
	}

	if storedToken.RevokedAt != nil {
		tx.Rollback()
		return nil, ErrTokenRevoked
	}

	if time.Now().After(storedToken.ExpiresAt) {
		tx.Rollback()
		return nil, ErrExpiredToken
	}

	if storedToken.UsedAt != nil {
		now := time.Now()
		if err := tx.Model(&RefreshToken{}).
			Where("token_family = ?", storedToken.TokenFamily).
			Where("revoked_at IS NULL").
			Update("revoked_at", now).Error; err != nil {
			tx.Rollback()
			return nil, err
		}
		if err := tx.Commit().Error; err != nil {
			return nil, err
		}
		return nil, ErrTokenReuse
	}

	now := time.Now()
	markResult := tx.Model(&RefreshToken{}).
		Where("id = ?", storedToken.ID).
		Where("used_at IS NULL").
		Update("used_at", now)
	if markResult.Error != nil {
		tx.Rollback()
		return nil, markResult.Error
	}
	if markResult.RowsAffected == 0 {
		if err := tx.Model(&RefreshToken{}).
			Where("token_family = ?", storedToken.TokenFamily).
			Where("revoked_at IS NULL").
			Update("revoked_at", now).Error; err != nil {
			tx.Rollback()
			return nil, err
		}
		if err := tx.Commit().Error; err != nil {
			return nil, err
		}
		return nil, ErrTokenReuse
	}

	newDBToken := &RefreshToken{
		UserID:      storedToken.UserID,
		TokenHash:   newTokenHash,
		TokenFamily: storedToken.TokenFamily,
		ExpiresAt:   expiresAt,
	}
	if err := tx.Create(newDBToken).Error; err != nil {
		tx.Rollback()
		return nil, err
	}

	result := &RotateResult{
		UserID:         storedToken.UserID,
		TokenFamily:    storedToken.TokenFamily,
		NewRefreshToken: newRefreshToken,
	}
	if err := tx.Commit().Error; err != nil {
		return nil, err
	}
	return result, nil
}

func (r *refreshTokenRepository) generateRandomToken() (string, error) {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.URLEncoding.EncodeToString(b), nil
}

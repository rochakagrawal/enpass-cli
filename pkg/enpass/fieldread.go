package enpass

import (
	"database/sql"
	"errors"
	"fmt"
	"strings"
)

// GetFieldByUUID reads one explicit item field (for example username or email)
// from a login entry. It is intentionally narrow: callers must name the field.
func (v *Vault) GetFieldByUUID(entryUUID string, fieldCandidates ...string) (*Card, error) {
	if v.db == nil {
		return nil, errors.New("vault is not initialized")
	}
	if strings.TrimSpace(entryUUID) == "" {
		return nil, errors.New("entry uuid is required")
	}
	for _, candidate := range fieldCandidates {
		candidate = strings.TrimSpace(candidate)
		if candidate == "" {
			continue
		}
		row := v.db.QueryRow(`
			SELECT item.uuid, itemfield.type, item.created_at, item.field_updated_at, item.title,
			       item.subtitle, item.note, item.trashed, item.deleted, item.category,
			       itemfield.label, itemfield.value, item.key, item.last_used, itemfield.sensitive, item.icon
			FROM item
			INNER JOIN itemfield ON item.uuid = itemfield.item_uuid
			WHERE item.uuid = ? AND item.deleted = 0 AND itemfield.deleted = 0
			  AND (lower(itemfield.type) = lower(?) OR lower(itemfield.label) = lower(?))
			ORDER BY itemfield.orde
			LIMIT 1
		`, entryUUID, candidate, candidate)
		var card Card
		err := row.Scan(
			&card.UUID, &card.Type, &card.CreatedAt, &card.UpdatedAt, &card.Title,
			&card.Subtitle, &card.Note, &card.Trashed, &card.Deleted, &card.Category,
			&card.Label, &card.value, &card.itemKey, &card.LastUsed, &card.Sensitive, &card.Icon,
		)
		if errors.Is(err, sql.ErrNoRows) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("retrieve entry field %q: %w", candidate, err)
		}
		card.RawValue = card.value
		return &card, nil
	}
	return nil, fmt.Errorf("field %v not found for entry %s", fieldCandidates, entryUUID)
}

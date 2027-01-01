// This file is part of the happyDeliver (R) project.
// Copyright (c) 2025 happyDomain
// Authors: Pierre-Olivier Mercier, et al.
//
// This program is offered under a commercial and under the AGPL license.
// For commercial licensing, contact us at <contact@happydomain.org>.
//
// For AGPL licensing:
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.

package storage

import (
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/google/uuid"
	"gorm.io/driver/postgres"
	"gorm.io/driver/sqlite"
	"gorm.io/gorm"

	"git.happydns.org/happyDeliver/internal/model"
	"git.happydns.org/happyDeliver/internal/utils"
)

var (
	ErrNotFound      = errors.New("not found")
	ErrAlreadyExists = errors.New("already exists")
	// ErrUnreadableReport is returned for a stored report that does not decode,
	// such as one made under another schema. Reanalyzing it replaces it.
	ErrUnreadableReport = errors.New("unreadable report")
)

// analysisTimeout is how long a message may be told as being analyzed. Past it,
// the analysis was most likely cut short by a restart. It is the time Postfix
// waits by default for our answer (lmtp_data_done_timeout) before it tries again.
const analysisTimeout = 10 * time.Minute

// parseStored decodes a stored report.
func parseStored(storedJSON []byte) (*model.Report, error) {
	var report model.Report
	if err := json.Unmarshal(storedJSON, &report); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrUnreadableReport, err)
	}
	return &report, nil
}

// Storage interface defines operations for persisting and retrieving data
type Storage interface {
	// Report operations
	// CreateReport stores a report. parentID is the test ID of the report
	// whose message attached this one, nil otherwise; reports with a parent
	// are left out of ListReportSummaries, and expire along with their parent
	// when it is already stored.
	CreateReport(testID uuid.UUID, rawEmail []byte, reportJSON []byte, parentID *uuid.UUID) (*Report, error)
	GetReport(testID uuid.UUID) (reportJSON []byte, rawEmail []byte, err error)
	GetReportJSON(testID uuid.UUID) ([]byte, error)
	ReportExists(testID uuid.UUID) (bool, error)
	// StartAnalysis records that a message of a test is being analyzed, until
	// the report of the test is created or FailAnalysis is called with the
	// returned ID.
	StartAnalysis(testID uuid.UUID) (analysisID uuid.UUID, err error)
	// FailAnalysis records that an analysis ended without a report.
	FailAnalysis(analysisID uuid.UUID) error
	// DeferTest records that a message of a test was refused for now.
	DeferTest(testID uuid.UUID) error
	// TestStatus tells how far a test is. A test never heard of is pending.
	// Several messages can be sent to one test: it is received as long as one
	// of them is being analyzed, whatever became of the others.
	TestStatus(testID uuid.UUID) (model.TestStatus, error)
	// DeleteOldTestProgress forgets the progress last recorded before olderThan.
	DeleteOldTestProgress(olderThan time.Time) (int64, error)
	// ReplaceReport stores the report of a reanalysis and returns it as
	// stored: with what became of the attached messages, which may have changed
	// while the reanalysis ran. The parent of an attached message gets its new
	// score and grade.
	ReplaceReport(testID uuid.UUID, reportJSON []byte) ([]byte, error)
	// LinkAttached stores the report of an attached message and links it from
	// its parent's, both or neither. When the parent links to one already,
	// attached is dropped and that link returned. A parent without a check of
	// this SHA-256 to link from gets model.ErrNoSuchAttachedMessage.
	LinkAttached(parentID uuid.UUID, sha256 string, attached *model.AttachedEmail) (*model.AttachedReport, error)
	// SetAttachedMissing records why an attached message has no report, unless
	// it got one meanwhile.
	SetAttachedMissing(parentID uuid.UUID, sha256 string, reason model.AttachedReportMissing) error
	// AbandonPendingAttached leaves to be requested the attached messages still
	// pending, and returns how many reports had some. Meant for the start of
	// the server, when no analysis can be running. A report that fails does not
	// stop the others: the count holds along with the error.
	AbandonPendingAttached() (int, error)
	DeleteOldReports(olderThan time.Time) (int64, error)
	ListReportSummaries(offset, limit int) ([]model.TestSummary, int64, error)
	GetReportSummary(testID uuid.UUID) (*model.TestSummary, error)
	// LastReportDate returns when the last report from source was made, or
	// ErrNotFound when there is none. Attached messages are left out.
	LastReportDate(source model.TestSummarySource) (time.Time, error)

	// Close closes the database connection
	Close() error
}

// DBStorage implements Storage using GORM
type DBStorage struct {
	db *gorm.DB
}

// NewStorage creates a new storage instance based on database type
func NewStorage(dbType, dsn string) (Storage, error) {
	var dialector gorm.Dialector

	switch dbType {
	case "sqlite":
		dialector = sqlite.Open(dsn)
	case "postgres":
		dialector = postgres.Open(dsn)
	default:
		return nil, fmt.Errorf("unsupported database type: %s", dbType)
	}

	db, err := gorm.Open(dialector, &gorm.Config{})
	if err != nil {
		return nil, fmt.Errorf("failed to connect to database: %w", err)
	}

	// Auto-migrate the schema
	if err := db.AutoMigrate(&Report{}, &TestProgress{}); err != nil {
		return nil, fmt.Errorf("failed to migrate database schema: %w", err)
	}

	return &DBStorage{db: db}, nil
}

// CreateReport creates a new report for a test, whose progress is over
func (s *DBStorage) CreateReport(testID uuid.UUID, rawEmail []byte, reportJSON []byte, parentID *uuid.UUID) (*Report, error) {
	var created *Report
	err := s.db.Transaction(func(tx *gorm.DB) (err error) {
		// Writing first takes the lock of SQLite ahead of any read: see modifyReport
		if err = tx.Where("test_id = ?", testID).Delete(&TestProgress{}).Error; err != nil {
			return fmt.Errorf("failed to clear test progress: %w", err)
		}
		created, err = createReport(tx, testID, rawEmail, reportJSON, parentID)
		return err
	})
	if err != nil {
		return nil, err
	}
	return created, nil
}

func createReport(db *gorm.DB, testID uuid.UUID, rawEmail []byte, reportJSON []byte, parentID *uuid.UUID) (*Report, error) {
	dbReport := &Report{
		TestID:     testID,
		RawEmail:   rawEmail,
		ReportJSON: reportJSON,
		ParentID:   parentID,
	}

	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err == nil {
		dbReport.AttachedPending = len(report.PendingAttached()) > 0
	}

	// A message analyzed on request, long after its parent, must not outlive
	// it: it would link back to a missing report, and keep part of an email
	// past its retention.
	if parentID != nil {
		var parent Report
		if err := db.Select("created_at").Where("test_id = ?", *parentID).Limit(1).Find(&parent).Error; err != nil {
			return nil, fmt.Errorf("failed to get parent report: %w", err)
		}
		// Left zero without a stored parent, for GORM to set it to now
		dbReport.CreatedAt = parent.CreatedAt
	}

	if err := db.Create(dbReport).Error; err != nil {
		return nil, fmt.Errorf("failed to create report: %w", err)
	}

	return dbReport, nil
}

// ReportExists checks if a report exists for the given test ID
func (s *DBStorage) ReportExists(testID uuid.UUID) (bool, error) {
	var count int64
	if err := s.db.Model(&Report{}).Where("test_id = ?", testID).Count(&count).Error; err != nil {
		return false, fmt.Errorf("failed to check report existence: %w", err)
	}
	return count > 0, nil
}

// StartAnalysis: see Storage.
func (s *DBStorage) StartAnalysis(testID uuid.UUID) (uuid.UUID, error) {
	return s.addTestProgress(testID, model.TestStatusReceived)
}

// FailAnalysis: see Storage.
func (s *DBStorage) FailAnalysis(analysisID uuid.UUID) error {
	// Nothing is left to update when another message got the test its report
	if err := s.db.Model(&TestProgress{}).Where("id = ?", analysisID).Update("status", string(model.TestStatusFailed)).Error; err != nil {
		return fmt.Errorf("failed to record failed analysis: %w", err)
	}
	return nil
}

// DeferTest: see Storage.
func (s *DBStorage) DeferTest(testID uuid.UUID) error {
	_, err := s.addTestProgress(testID, model.TestStatusDeferred)
	return err
}

// addTestProgress records a new message of a test. It supersedes those that came
// to nothing, but not those being analyzed.
func (s *DBStorage) addTestProgress(testID uuid.UUID, status model.TestStatus) (uuid.UUID, error) {
	progress := &TestProgress{ID: uuid.New(), TestID: testID, Status: string(status)}
	err := s.db.Transaction(func(tx *gorm.DB) error {
		if err := tx.Where("test_id = ? AND status <> ?", testID, string(model.TestStatusReceived)).Delete(&TestProgress{}).Error; err != nil {
			return err
		}
		return tx.Create(progress).Error
	})
	if err != nil {
		return uuid.Nil, fmt.Errorf("failed to record test progress: %w", err)
	}
	return progress.ID, nil
}

// TestStatus: see Storage.
func (s *DBStorage) TestStatus(testID uuid.UUID) (model.TestStatus, error) {
	// Read ahead of the report, which replaces it: the other way around, a
	// report created in between would make the test look pending again.
	var progress []TestProgress
	if err := s.db.Where("test_id = ?", testID).Order("updated_at").Find(&progress).Error; err != nil {
		return "", fmt.Errorf("failed to get test progress: %w", err)
	}

	exists, err := s.ReportExists(testID)
	if err != nil {
		return "", err
	}
	if exists {
		return model.TestStatusAnalyzed, nil
	}

	status := model.TestStatusPending
	for _, p := range progress {
		if model.TestStatus(p.Status) != model.TestStatusReceived {
			status = model.TestStatus(p.Status) // the latest wins
		} else if time.Since(p.UpdatedAt) <= analysisTimeout {
			return model.TestStatusReceived, nil
		}
	}
	return status, nil
}

// DeleteOldTestProgress: see Storage.
func (s *DBStorage) DeleteOldTestProgress(olderThan time.Time) (int64, error) {
	result := s.db.Where("updated_at < ?", olderThan).Delete(&TestProgress{})
	if result.Error != nil {
		return 0, fmt.Errorf("failed to delete old test progress: %w", result.Error)
	}
	return result.RowsAffected, nil
}

// GetReport retrieves a report by test ID, returning the raw JSON and email bytes
func (s *DBStorage) GetReport(testID uuid.UUID) ([]byte, []byte, error) {
	var dbReport Report
	if err := s.db.Where("test_id = ?", testID).Order("created_at DESC").First(&dbReport).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, fmt.Errorf("failed to get report: %w", err)
	}

	return dbReport.ReportJSON, dbReport.RawEmail, nil
}

// GetReportJSON retrieves the report of a test ID, without the email it was
// made from.
func (s *DBStorage) GetReportJSON(testID uuid.UUID) ([]byte, error) {
	var dbReport Report
	if err := s.db.Select("report_json").Where("test_id = ?", testID).Order("created_at DESC").First(&dbReport).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, ErrNotFound
		}
		return nil, fmt.Errorf("failed to get report: %w", err)
	}

	return dbReport.ReportJSON, nil
}

// modifyReport replaces the stored report of a test by the one modify makes of
// it. No other change to that report can happen in between, even from another
// process.
func (s *DBStorage) modifyReport(testID uuid.UUID, modify func(tx *gorm.DB, storedJSON []byte) (*model.Report, error)) (reportJSON []byte, err error) {
	err = s.db.Transaction(func(tx *gorm.DB) error {
		row := func() *gorm.DB { return tx.Model(&Report{}).Where("test_id = ?", testID) }

		// Writing first, even nothing new, takes the lock ahead of the read:
		// on the row with PostgreSQL, on the database with SQLite, which would
		// otherwise refuse to upgrade one of two concurrent readers.
		lock := row().UpdateColumn("test_id", testID)
		if lock.Error != nil {
			return fmt.Errorf("failed to lock report: %w", lock.Error)
		}
		if lock.RowsAffected == 0 {
			return ErrNotFound
		}

		var stored Report
		if err := row().Select("report_json").Take(&stored).Error; err != nil {
			return fmt.Errorf("failed to get report: %w", err)
		}

		report, err := modify(tx, stored.ReportJSON)
		if err != nil {
			return err
		}
		if reportJSON, err = json.Marshal(report); err != nil {
			return fmt.Errorf("failed to marshal report: %w", err)
		}
		if err := row().Updates(map[string]any{
			"report_json":      reportJSON,
			"attached_pending": len(report.PendingAttached()) > 0,
		}).Error; err != nil {
			return fmt.Errorf("failed to update report: %w", err)
		}
		return nil
	})
	return reportJSON, err
}

// ReplaceReport: see Storage.
func (s *DBStorage) ReplaceReport(testID uuid.UUID, reportJSON []byte) ([]byte, error) {
	var report model.Report
	if err := json.Unmarshal(reportJSON, &report); err != nil {
		return nil, fmt.Errorf("failed to parse report: %w", err)
	}
	return s.modifyReport(testID, func(tx *gorm.DB, storedJSON []byte) (*model.Report, error) {
		// A report too old to be read has no attached report to keep
		if stored, err := parseStored(storedJSON); err == nil {
			report.KeepAttached(stored)
		}
		if err := refreshParent(tx, testID, &report); err != nil {
			return nil, err
		}
		return &report, nil
	})
}

// refreshParent updates what the parent of report, if any, says of it.
func refreshParent(tx *gorm.DB, testID uuid.UUID, report *model.Report) error {
	if report.ParentId == nil {
		return nil
	}
	parentID, err := utils.Base32ToUUID(*report.ParentId)
	if err != nil {
		return fmt.Errorf("failed to parse parent ID: %w", err)
	}

	link := (&model.AttachedEmail{TestID: testID, Report: report}).Link()
	_, err = (&DBStorage{db: tx}).modifyReport(parentID, func(_ *gorm.DB, storedJSON []byte) (*model.Report, error) {
		parent, err := parseStored(storedJSON)
		if err != nil {
			return nil, err
		}
		parent.RefreshAttachedReport(link)
		return parent, nil
	})
	if errors.Is(err, ErrNotFound) {
		return nil // expired
	}
	if errors.Is(err, ErrUnreadableReport) {
		log.Printf("Report %s not updated with the reanalysis of its attached message %s: %v", parentID, testID, err)
		return nil
	}
	return err
}

// errAlreadyLinked ends the transaction of LinkAttached with nothing to write.
var errAlreadyLinked = errors.New("already linked")

// LinkAttached: see Storage.
func (s *DBStorage) LinkAttached(parentID uuid.UUID, sha256 string, attached *model.AttachedEmail) (*model.AttachedReport, error) {
	attachedJSON, err := json.Marshal(attached.Report)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal attached report: %w", err)
	}

	link := attached.Link()
	_, err = s.modifyReport(parentID, func(tx *gorm.DB, storedJSON []byte) (*model.Report, error) {
		parent, err := parseStored(storedJSON)
		if err != nil {
			return nil, err
		}
		if existing := parent.AttachedReportOf(sha256); existing != nil {
			link = existing
			return nil, errAlreadyLinked
		}
		if !parent.HasAttachment(sha256) {
			return nil, model.ErrNoSuchAttachedMessage
		}
		if _, err := createReport(tx, attached.TestID, attached.RawEmail, attachedJSON, &parentID); err != nil {
			return nil, err
		}
		parent.LinkAttachedReport(sha256, link)
		return parent, nil
	})
	if err != nil && !errors.Is(err, errAlreadyLinked) {
		return nil, err
	}
	return link, nil
}

// SetAttachedMissing: see Storage.
func (s *DBStorage) SetAttachedMissing(parentID uuid.UUID, sha256 string, reason model.AttachedReportMissing) error {
	_, err := s.modifyReport(parentID, func(_ *gorm.DB, storedJSON []byte) (*model.Report, error) {
		parent, err := parseStored(storedJSON)
		if err != nil {
			return nil, err
		}
		parent.SetAttachedMissing(sha256, reason)
		return parent, nil
	})
	return err
}

// AbandonPendingAttached: see Storage.
func (s *DBStorage) AbandonPendingAttached() (int, error) {
	var testIDs []uuid.UUID
	if err := s.db.Model(&Report{}).Where("attached_pending = ?", true).Pluck("test_id", &testIDs).Error; err != nil {
		return 0, fmt.Errorf("failed to list reports with pending attached messages: %w", err)
	}
	var abandoned int
	var errs []error
	for _, testID := range testIDs {
		_, err := s.modifyReport(testID, func(_ *gorm.DB, storedJSON []byte) (*model.Report, error) {
			report, err := parseStored(storedJSON)
			if err != nil {
				return nil, err
			}
			for _, sha256 := range report.PendingAttached() {
				report.SetAttachedMissing(sha256, model.AttachedReportMissingNotRequested)
			}
			return report, nil
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("report %s: %w", testID, err))
			continue
		}
		abandoned++
	}
	return abandoned, errors.Join(errs...)
}

// DeleteOldReports deletes reports older than the specified time
func (s *DBStorage) DeleteOldReports(olderThan time.Time) (int64, error) {
	result := s.db.Where("created_at < ?", olderThan).Delete(&Report{})
	if result.Error != nil {
		return 0, fmt.Errorf("failed to delete old reports: %w", result.Error)
	}
	return result.RowsAffected, nil
}

// reportSummaryRow is used internally to scan SQL results before converting to model.TestSummary
type reportSummaryRow struct {
	TestID     uuid.UUID
	Score      *int // nil when the report has no overall grade
	Grade      *string
	FromDomain string
	Source     string
	CreatedAt  time.Time
}

// summarySelect is the column list reading a reportSummaryRow out of the
// stored report JSON, without loading the report nor the raw email.
func (s *DBStorage) summarySelect() (string, error) {
	switch s.db.Dialector.Name() {
	case "postgres":
		return `test_id, ` +
			`(convert_from(report_json, 'UTF8')::jsonb->>'score')::int as score, ` +
			`convert_from(report_json, 'UTF8')::jsonb->>'grade' as grade, ` +
			`convert_from(report_json, 'UTF8')::jsonb->'dns_results'->>'from_domain' as from_domain, ` +
			`convert_from(report_json, 'UTF8')::jsonb->>'source' as source, ` +
			`created_at`, nil
	case "sqlite":
		return `test_id, ` +
			`json_extract(report_json, '$.score') as score, ` +
			`json_extract(report_json, '$.grade') as grade, ` +
			`json_extract(report_json, '$.dns_results.from_domain') as from_domain, ` +
			`json_extract(report_json, '$.source') as source, ` +
			`created_at`, nil
	default:
		return "", fmt.Errorf("report summaries not implemented in this database dialect")
	}
}

func (r reportSummaryRow) summary() model.TestSummary {
	s := model.TestSummary{
		TestId:    utils.UUIDToBase32(r.TestID),
		Score:     r.Score,
		CreatedAt: r.CreatedAt,
	}
	if r.Grade != nil && *r.Grade != "" {
		s.Grade = utils.PtrTo(model.TestSummaryGrade(*r.Grade))
	}
	if r.FromDomain != "" {
		s.FromDomain = utils.PtrTo(r.FromDomain)
	}
	if r.Source != "" {
		s.Source = utils.PtrTo(model.TestSummarySource(r.Source))
	}
	return s
}

// ListReportSummaries returns a paginated list of lightweight report summaries
func (s *DBStorage) ListReportSummaries(offset, limit int) ([]model.TestSummary, int64, error) {
	var total int64
	// The reports of attached messages are reached from the report of the
	// message that attaches them, not listed on their own.
	if err := s.db.Model(&Report{}).Where("parent_id IS NULL").Count(&total).Error; err != nil {
		return nil, 0, fmt.Errorf("failed to count reports: %w", err)
	}

	if total == 0 {
		return []model.TestSummary{}, 0, nil
	}

	selectExpr, err := s.summarySelect()
	if err != nil {
		return nil, 0, err
	}

	var rows []reportSummaryRow
	err = s.db.Model(&Report{}).
		Select(selectExpr).
		Where("parent_id IS NULL").
		Order("created_at DESC").
		Offset(offset).
		Limit(limit).
		Scan(&rows).Error
	if err != nil {
		return nil, 0, fmt.Errorf("failed to list report summaries: %w", err)
	}

	summaries := make([]model.TestSummary, 0, len(rows))
	for _, r := range rows {
		summaries = append(summaries, r.summary())
	}

	return summaries, total, nil
}

// GetReportSummary returns the lightweight summary of the report of a test,
// or ErrNotFound when no report was received for it.
func (s *DBStorage) GetReportSummary(testID uuid.UUID) (*model.TestSummary, error) {
	selectExpr, err := s.summarySelect()
	if err != nil {
		return nil, err
	}

	var rows []reportSummaryRow
	err = s.db.Model(&Report{}).
		Select(selectExpr).
		Where("test_id = ?", testID).
		Order("created_at DESC").
		Limit(1).
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("failed to get report summary: %w", err)
	}
	if len(rows) == 0 {
		return nil, ErrNotFound
	}

	summary := rows[0].summary()
	return &summary, nil
}

// LastReportDate returns when the last report from source was made, or
// ErrNotFound when there is none.
func (s *DBStorage) LastReportDate(source model.TestSummarySource) (time.Time, error) {
	selectExpr, err := s.summarySelect()
	if err != nil {
		return time.Time{}, err
	}

	var rows []reportSummaryRow
	err = s.db.Table("(?) AS summaries", s.db.Model(&Report{}).Select(selectExpr).Where("parent_id IS NULL")).
		Select("created_at").
		Where("source = ?", string(source)).
		Order("created_at DESC").
		Limit(1).
		Scan(&rows).Error
	if err != nil {
		return time.Time{}, fmt.Errorf("failed to get the date of the last report: %w", err)
	}
	if len(rows) == 0 {
		return time.Time{}, ErrNotFound
	}
	return rows[0].CreatedAt, nil
}

// Close closes the database connection
func (s *DBStorage) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// GetAllReports retrieves all reports from the database
func GetAllReports(s Storage) ([]Report, error) {
	dbStorage, ok := s.(*DBStorage)
	if !ok {
		return nil, fmt.Errorf("storage type does not support GetAllReports")
	}

	var reports []Report
	if err := dbStorage.db.Find(&reports).Error; err != nil {
		return nil, fmt.Errorf("failed to retrieve reports: %w", err)
	}

	return reports, nil
}

// CreateReportFromBackup creates a report from backup data, preserving timestamps
func CreateReportFromBackup(s Storage, report *Report) (*Report, error) {
	dbStorage, ok := s.(*DBStorage)
	if !ok {
		return nil, fmt.Errorf("storage type does not support CreateReportFromBackup")
	}

	// Use Create to insert the report with all fields including timestamps
	if err := dbStorage.db.Create(report).Error; err != nil {
		return nil, fmt.Errorf("failed to create report from backup: %w", err)
	}

	return report, nil
}

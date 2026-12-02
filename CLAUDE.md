# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

A Django 5 app (single app: `salesapp`, project config in `config/`) for reconciling daily restaurant branch sales. It tracks money in OMR (3 decimal places; AED cash is converted using a per-entry exchange rate). The timezone is `Asia/Muscat`. The UI is server-rendered Django templates with no JS build step. Only dependencies: Django and openpyxl (used for the Excel export).

## Commands

```bash
venv\Scripts\activate                      # Windows venv (venv/ is gitignored)
pip install -r requirements.txt
python manage.py migrate
python manage.py create_admin <username> <password>   # bootstrap the first admin
python manage.py runserver                 # http://127.0.0.1:8000/login/

python manage.py test salesapp                                          # all tests
python manage.py test salesapp.tests.CalendarStageTests                  # one class
python manage.py test salesapp.tests.CalendarStageTests.test_full_day_moves_through_every_stage  # one test

python manage.py makemigrations salesapp   # after any model change
```

There is no linter or formatter configured.

## Configuration

`config/settings.py` reads these settings from environment variables, with dev defaults: `SECRET_KEY`, `DEBUG` (defaults to `'True'`), `ALLOWED_HOSTS`, `HTTPS_ENABLED`, and `DB_ENGINE`/`DB_NAME`/`DB_USER`/`DB_PASSWORD`/`DB_HOST`/`DB_PORT`. Without `DB_ENGINE` it uses local SQLite. Production uses PostgreSQL through these variables, so don't hard-code database settings. `VARIANCE_THRESHOLD` (5) is the difference that counts as a flagged discrepancy. The cache is LocMem and holds the login rate limiter.

## Architecture

Almost all logic is in two large files: `salesapp/models.py` (~600 lines) and `salesapp/views.py` (~3200 lines, function-based views plus many `_private` helpers). `salesapp/urls.py` maps them.

**Roles and access.** `UserProfile.role` is one of `waiter`, `collector`, `audit`, `manager`, `sales_manager` (both view-only), `admin`, or `it`. Every view is guarded by `@role_required(...)` in `decorators.py`. `admin` and `it` (`is_full_access`) always pass. The decorator also rejects any upload over 10 MB for the whole system. `entry_gate` at `/` sends non-waiters to their own role's page (`_redirect_for_role`). Waiters log in at `/login/` with a branch code + password (`branch_login_view`). Everyone else logs in at `/staff-login/`. Each waiter is locked to `profile.branch`.

**The shift lifecycle.** A `ShiftEntry` is one waiter submission for a branch/date/shift (cash denomination counts, visa rows, delivery sources, discounts, attachments). It moves through four stages (`ENTRY_STAGES` / `_entry_stage` in views.py):
1. `awaiting_sales`: Audit reviews the sales figures and sets `is_audited`.
2. `awaiting_collection`: the collector recounts the cash and creates a `CollectorHandover` (one-to-one, `entry.collector`).
3. `awaiting_cash_approval`: Audit reconciles the cash difference (`handover.reconciled`; a note is required if there is a difference).
4. `complete`.

When every shift `1..branch.shifts_per_day` for a day is approved, Audit closes the day with a `DayClose`, which stores the Foodics figure for the **whole day**. Day-level variance = the sum of `sales_actual` for the day's shifts − Foodics. Separately, a waiter can raise a request on an entry (`request_status`: pending/approved/rejected). Rejecting one requires an Audit `request_decision_note`.

**Totals are always computed on the server.** `ShiftEntry.save()` and `CollectorHandover.save()` call `recalculate()`. Never trust totals posted from the browser. Saving a `CollectorHandover` also re-saves its `ShiftEntry`, because once the collector has counted, their cash replaces the waiter's in `final_cash_total`. The waiter's original `cash_total` is kept for the diff. The cash-cancellation amount is informational and is not deducted. `sales_actual` (cash + visa, delivery excluded) is the figure compared against Foodics. When writing new money logic, use `Decimal` and the `_dec`/`_clean_number` helpers.

**Edit history.** On first save, both models capture an `original_snapshot`. Audit corrections are diffed against that snapshot (`_shift_field_diffs`, `_compute_handover_changes`) and displayed as "changed from X to Y". Any significant action should call `log_activity(request, action, description, details=...)`. The `action` must be one of `ActivityLog.ACTION_CHOICES`, and adding a new one requires a migration.

**Business date.** Branches have opening hours (`day_cutoff` → `day_end`), which may run past midnight. `Branch.business_date()` decides which date a submission belongs to. A submission made after closing goes to the next day and is flagged `submitted_late`. Use this method instead of `timezone.localdate()` whenever you need the date of a branch's report.

**Branch calendar (Audit page).** Opening a branch on `/dashboard/` fetches `branch_calendar_view` (`/dashboard/calendar/`), which returns only the `_calendar_body.html` fragment: a month of stage counts per business day and the selected day's approve cards. The cards post to the existing views (`approve_all`, `close_day`, `cash_reconcile_action`, `collector_approve_all`) with a `next` that reopens the same branch + day (`?cal_branch=&cal_month=&cal_day=`). Those views prefer `_safe_next(request)` over their default redirect, so keep that when touching them. A day counts as Missing only from `Branch.start_date` (or the branch's first report when unset). On the calendar a shift stays in Sales Review until its day is closed (`_calendar_stage`); everywhere else the stage comes from `_entry_stage`.

**Archiving and opened shifts.** Archiving hides a shift from every total. `ShiftEntry.archive_block_reason()` refuses it once the collector has counted the cash or the day is closed; unarchiving is always allowed, unless that slot was sent again. For a shift a waiter missed, Audit or Admin can open it from the calendar's Missing row (`shift_opening_view`, `ShiftOpening`). This works only for an earlier day that isn't closed. The opening can be used once within 24 hours, even outside opening hours. The waiter page then shows a banner, and `?opening=<id>` fixes the date and shift on the form.

**Other modules:** `BankDeposit` (+ `BankDepositEvent`/`BankDepositFile`) is the collector's periodic bank deposit covering a date range of branch cash, with excluded branches and a return/approve flow. `WaiterResetLink` provides token-based password reset links for waiters. The daily sales report is available as HTML and as an Excel export (openpyxl). Uploaded files go to `media/` (gitignored).

**Templates.** These are in `salesapp/templates/salesapp/`. Files starting with `_` are partials included by multiple pages, e.g. the shared branch picker, stage filter, and cash/notes cards. Custom filters are in `templatetags/app_filters.py`. The UI text is English. Number inputs accept Arabic/Eastern digits, which views normalize.

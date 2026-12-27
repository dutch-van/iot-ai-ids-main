# Project Board Workflow

## Purpose
This document defines the project board workflow and issue requirements for the IoT AI IDS project.

## Project Board Workflow

### Board Columns
- **Backlog**: Issues that have been identified but not yet prioritized.
- **Ready**: Issues that are prioritized and ready to be worked on.
- **In Progress**: Issues currently being worked on by the accountable owner.
- **Review**: Issues that have been completed and are awaiting review.
- **Integration**: Changes that have been merged and are being integrated.
- **Done**: Issues that have been fully completed and verified.

### Workflow Rules
1. New issues start in **Backlog**.
2. The project manager (Akhina) moves issues to **Ready** when they are prioritized and all required fields are complete.
3. The accountable owner moves issues to **In Progress** when work begins.
4. When work is complete, the owner moves the issue to **Review**.
5. After review and approval, the issue moves to **Integration**.
6. After integration verification, the issue moves to **Done**.

## Issue Requirements

Every issue MUST include the following fields:

### 1. Objective
A clear, concise statement of what the issue aims to achieve.

### 2. Accountable Owner
The team member responsible for delivering the work. Only one accountable owner per issue.

### 3. Dependencies
Any issues, tasks, or external factors that must be completed before this issue can be started.

### 4. Implementation Steps
A checklist or numbered list of steps to implement the solution.

### 5. Expected Outputs
What artifacts, code, documentation, or results are expected upon completion.

### 6. Acceptance Criteria
Measurable conditions that must be met for the issue to be considered complete.

### 7. Testing Evidence
Evidence that the work has been tested, including test results, screenshots, or verification steps.

## Issue Template
Use the `.github/ISSUE_TEMPLATE/work_package.yml` issue form to create new issues. This ensures all required fields are included.

## Responsible Use
All work on this project is limited to isolated, authorized laboratory environments. No traffic generation or attack scenarios may be conducted outside of controlled test environments.

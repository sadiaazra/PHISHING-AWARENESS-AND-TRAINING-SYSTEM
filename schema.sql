-- ============================================================================
-- Phishing Awareness and Training System — MySQL Database Schema
-- Matches Database Design.docx (10 Tables) + ReferralSource for Social Media
-- ============================================================================

CREATE DATABASE IF NOT EXISTS phishing_awareness
  CHARACTER SET utf8mb4
  COLLATE utf8mb4_unicode_ci;

USE phishing_awareness;

-- 1. Employee (Admin + 30 Simulated Employees)
CREATE TABLE IF NOT EXISTS Employee (
  EmployeeID INT AUTO_INCREMENT PRIMARY KEY,
  FirstName VARCHAR(100) NOT NULL,
  LastName VARCHAR(100) NOT NULL,
  Email VARCHAR(255) NOT NULL UNIQUE,
  PasswordHash VARCHAR(255) NOT NULL,
  Role ENUM('Admin', 'Employee') NOT NULL DEFAULT 'Employee',
  AccountStatus ENUM('Active', 'Deactivated') NOT NULL DEFAULT 'Active'
) ENGINE=InnoDB;

-- 2. Campaign (Single Baseline Campaign)
CREATE TABLE IF NOT EXISTS Campaign (
  CampaignID INT AUTO_INCREMENT PRIMARY KEY,
  Name VARCHAR(200) NOT NULL,
  Status ENUM('Draft', 'Launched', 'FollowUpEnabled') NOT NULL DEFAULT 'Draft',
  LaunchDate DATETIME NULL
) ENGINE=InnoDB;

-- 3. EmailTemplate (1 Legitimate + 1 Phishing)
CREATE TABLE IF NOT EXISTS EmailTemplate (
  TemplateID INT AUTO_INCREMENT PRIMARY KEY,
  CampaignID INT NOT NULL,
  Name VARCHAR(200) NOT NULL,
  Subject VARCHAR(255) NOT NULL,
  SenderName VARCHAR(150) NOT NULL,
  SenderEmail VARCHAR(255) NOT NULL,
  Content TEXT NOT NULL,
  TemplateType ENUM('Legitimate', 'Phishing') NOT NULL,
  CONSTRAINT fk_template_campaign
    FOREIGN KEY (CampaignID) REFERENCES Campaign(CampaignID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 4. SimulatedMessage (2 Messages Delivered per Selected Employee)
CREATE TABLE IF NOT EXISTS SimulatedMessage (
  MessageID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL,
  TemplateID INT NOT NULL,
  DeliveredAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  InboxStatus ENUM('Unread', 'Read', 'Reported', 'Ignored') NOT NULL DEFAULT 'Unread',
  CONSTRAINT fk_msg_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE,
  CONSTRAINT fk_msg_template
    FOREIGN KEY (TemplateID) REFERENCES EmailTemplate(TemplateID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 5. MessageAction (Tracks Open, Click, Report, Ignore)
CREATE TABLE IF NOT EXISTS MessageAction (
  MessageActionID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL,
  MessageID INT NOT NULL,
  ActionType ENUM('Open', 'Click', 'Report', 'Ignore') NOT NULL,
  ActionAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_action_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE,
  CONSTRAINT fk_action_message
    FOREIGN KEY (MessageID) REFERENCES SimulatedMessage(MessageID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 6. RiskScore (0, +50, or +100 Baseline Risk Assessment)
CREATE TABLE IF NOT EXISTS RiskScore (
  RiskScoreID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL,
  Score INT NOT NULL DEFAULT 0,
  CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_risk_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 7. TrainingModule (Single Phishing Awareness Module)
CREATE TABLE IF NOT EXISTS TrainingModule (
  TrainingModuleID INT AUTO_INCREMENT PRIMARY KEY,
  Title VARCHAR(255) NOT NULL,
  Content TEXT NOT NULL,
  CreatedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

-- 8. TrainingAssignment (Auto-assigned at +50 or +100; tracks ReferralSource)
CREATE TABLE IF NOT EXISTS TrainingAssignment (
  AssignmentID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL,
  RiskScoreID INT NOT NULL,
  TrainingModuleID INT NOT NULL,
  Status ENUM('Assigned', 'Completed') NOT NULL DEFAULT 'Assigned',
  ReferralSource VARCHAR(50) NULL,
  AssignedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CompletedAt DATETIME NULL,
  CONSTRAINT fk_assign_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE,
  CONSTRAINT fk_assign_risk
    FOREIGN KEY (RiskScoreID) REFERENCES RiskScore(RiskScoreID)
    ON DELETE CASCADE,
  CONSTRAINT fk_assign_module
    FOREIGN KEY (TrainingModuleID) REFERENCES TrainingModule(TrainingModuleID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 9. FollowUpTest (1:1 per Eligible Employee after Training Completed)
CREATE TABLE IF NOT EXISTS FollowUpTest (
  FollowUpTestID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL UNIQUE,
  AssignmentID INT NOT NULL UNIQUE,
  Title VARCHAR(255) NOT NULL,
  Status ENUM('Locked', 'Available', 'Completed') NOT NULL DEFAULT 'Locked',
  AvailabilityRule VARCHAR(255) NOT NULL DEFAULT 'Baseline +50/+100 & Training Completed (1 Attempt)',
  CONSTRAINT fk_followup_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE,
  CONSTRAINT fk_followup_assignment
    FOREIGN KEY (AssignmentID) REFERENCES TrainingAssignment(AssignmentID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

-- 10. FollowUpResult (1:1 Single-Attempt Quiz Score)
CREATE TABLE IF NOT EXISTS FollowUpResult (
  FollowUpResultID INT AUTO_INCREMENT PRIMARY KEY,
  EmployeeID INT NOT NULL UNIQUE,
  FollowUpTestID INT NOT NULL UNIQUE,
  SelectedOption VARCHAR(10) NOT NULL,
  Score INT NOT NULL,
  CompletedAt DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_result_employee
    FOREIGN KEY (EmployeeID) REFERENCES Employee(EmployeeID)
    ON DELETE CASCADE,
  CONSTRAINT fk_result_test
    FOREIGN KEY (FollowUpTestID) REFERENCES FollowUpTest(FollowUpTestID)
    ON DELETE CASCADE
) ENGINE=InnoDB;

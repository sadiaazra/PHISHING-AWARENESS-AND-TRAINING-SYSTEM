-- ============================================================================
-- Phishing Awareness and Training System — Seed Data
-- 1 Security Admin + 30 Simulated Employees + 1 Campaign + 2 Templates + 1 Training Module
-- Default Password for all demo accounts: Password123!
-- SHA-256 hash of 'Password123!' = 5751a44782594819e4cb8aa27c2c9d87a420af82bc6a5a05bc7f19c3bb00452b
-- ============================================================================

USE phishing_awareness;

-- Security Administrator
INSERT INTO Employee (FirstName, LastName, Email, PasswordHash, Role, AccountStatus) VALUES
('Security', 'Admin', 'admin@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Admin', 'Active');

-- 30 Simulated Employees (Password for all: password123)
INSERT INTO Employee (FirstName, LastName, Email, PasswordHash, Role, AccountStatus) VALUES
('Alice', 'Johnson', 'ajohnson@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Brian', 'Smith', 'bsmith@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Carla', 'Diaz', 'cdiaz@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('David', 'Kim', 'dkim@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Samia', 'Rahman', 'srahman@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Neha', 'Patel', 'npatel@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Marcus', 'Lee', 'mlee@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Elena', 'Gomez', 'egomez@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Noah', 'Brown', 'nbrown@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Priya', 'Sharma', 'psharma@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Lucas', 'Miller', 'lmiller@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Sophia', 'Chen', 'schen@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Ethan', 'Davis', 'edavis@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Maya', 'Wilson', 'mwilson@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Liam', 'Taylor', 'ltaylor@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Ava', 'Martinez', 'amartinez@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Omar', 'Hassan', 'ohassan@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Chloe', 'Anderson', 'canderson@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Daniel', 'Thomas', 'dthomas@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Zara', 'Ali', 'zali@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Henry', 'Moore', 'hmoore@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Grace', 'White', 'gwhite@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Ryan', 'Clark', 'rclark@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Hannah', 'Lewis', 'hlewis@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Julian', 'Walker', 'jwalker@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Nora', 'Hall', 'nhall@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Caleb', 'Young', 'cyoung@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Isla', 'King', 'iking@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Owen', 'Scott', 'oscott@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active'),
('Mia', 'Adams', 'madams@org.com', 'ef92b778bafe771e89245b89ecbc08a44a4e166c06659911881f383d4473e94f', 'Employee', 'Active');

-- Single Baseline Campaign
INSERT INTO Campaign (Name, Status, LaunchDate) VALUES
('Baseline Phishing Campaign', 'Draft', NULL);

-- Two Required Email Templates (1 Phishing + 1 Legitimate)
INSERT INTO EmailTemplate (CampaignID, Name, Subject, SenderName, SenderEmail, Content, TemplateType) VALUES
(1, 'Urgent Password Reset', 'Action Required: Reset Password', 'IT Support', 'support@sim-check.local',
 'Hello,\n\nYour company password expires in 2 hours. Please click the link below to verify and keep your account active.\n\nThank you,\nIT Helpdesk', 'Phishing'),
(1, 'HR Newsletter', 'Quarterly Company Newsletter', 'HR Department', 'hr@org.com',
 'Hello Team,\n\nHere are this quarter''s company updates, upcoming holiday hours, and wellness benefits reminders.\n\nBest regards,\nHuman Resources', 'Legitimate');

-- Single Phishing Awareness Training Module
INSERT INTO TrainingModule (Title, Content) VALUES
('Phishing Awareness Training Module — Key Security Rules',
 '1. Check the sender email address carefully (e.g., support@sim-check.local vs. your official @org.com domain).\n2. Never click urgent "Reset Password in 2 Hours" links inside unexpected messages.\n3. Always click [! Report Email] in your inbox when a message looks suspicious.');

-- =============================================
-- NetShield Database Schema
-- SQL Server Express
-- =============================================

-- 1. CREATE DATABASE
IF NOT EXISTS (SELECT name FROM sys.databases WHERE name = 'NetShieldDB')
BEGIN
    CREATE DATABASE NetShieldDB;
END
GO

USE NetShieldDB;
GO

-- =============================================
-- 2. CREATE TABLES
-- =============================================

-- packets table
CREATE TABLE packets (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    captured_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    src_ip VARCHAR(45) NOT NULL,
    dst_ip VARCHAR(45) NOT NULL,
    src_port INT NOT NULL,
    dst_port INT NOT NULL,
    protocol INT NOT NULL,
    payload_size INT NOT NULL DEFAULT 0,
    flags VARCHAR(50) NULL,
    ttl INT NOT NULL
);
GO

-- alerts table
CREATE TABLE alerts (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    created_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    alert_type VARCHAR(50) NOT NULL,
    severity VARCHAR(20) NOT NULL,
    src_ip VARCHAR(45) NOT NULL DEFAULT 'unknown',
    distinct_ports_count INT NOT NULL DEFAULT 0,
    time_window_seconds INT NOT NULL DEFAULT 5,
    description NVARCHAR(500) NULL,
    resolved BIT NOT NULL DEFAULT 0,
    resolved_at DATETIME2 NULL,
    email_sent BIT NOT NULL DEFAULT 0
);
GO

-- blacklist table
CREATE TABLE blacklist (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    reason NVARCHAR(200) NULL,
    blocked_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    unblocked_at DATETIME2 NULL,
    is_active BIT NOT NULL DEFAULT 1,
    alert_id BIGINT NULL,
    CONSTRAINT FK_blacklist_alert FOREIGN KEY (alert_id) REFERENCES alerts(id) ON DELETE SET NULL
);
GO

-- traffic_stats table
CREATE TABLE traffic_stats (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    recorded_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME(),
    packets_per_sec BIGINT NOT NULL DEFAULT 0,
    bytes_per_sec BIGINT NOT NULL DEFAULT 0,
    tcp_count BIGINT NOT NULL DEFAULT 0
);
GO

-- rules_config table
CREATE TABLE rules_config (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    rule_name VARCHAR(50) NOT NULL UNIQUE,
    enabled BIT NOT NULL DEFAULT 1,
    threshold INT NOT NULL DEFAULT 20,
    time_window_seconds INT NOT NULL DEFAULT 5,
    severity VARCHAR(20) NOT NULL DEFAULT 'HIGH',
    updated_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

-- blacklist_audit table
CREATE TABLE blacklist_audit (
    id BIGINT IDENTITY(1,1) PRIMARY KEY,
    ip_address VARCHAR(45) NOT NULL,
    action VARCHAR(20) NOT NULL,
    actioned_at DATETIME2 NOT NULL DEFAULT SYSUTCDATETIME()
);
GO

-- =============================================
-- 3. CREATE INDEXES
-- =============================================

CREATE INDEX idx_alerts_src_ip ON alerts(src_ip);
CREATE INDEX idx_alerts_created_at ON alerts(created_at);
CREATE INDEX idx_alerts_severity ON alerts(severity);
CREATE INDEX idx_alerts_resolved ON alerts(resolved);
CREATE INDEX idx_blacklist_ip_address ON blacklist(ip_address);
CREATE INDEX idx_blacklist_is_active ON blacklist(is_active);
CREATE INDEX idx_packets_src_ip ON packets(src_ip);
CREATE INDEX idx_packets_captured_at ON packets(captured_at);
GO

-- =============================================
-- 4. INSERT DEFAULT DATA
-- =============================================

INSERT INTO rules_config (rule_name, enabled, threshold, time_window_seconds, severity)
VALUES ('PORT_SCAN', 1, 20, 5, 'HIGH');

INSERT INTO rules_config (rule_name, enabled, threshold, time_window_seconds, severity)
VALUES ('PING_DETECTED', 1, 1, 0, 'MEDIUM');
GO

-- =============================================
-- 5. STORED PROCEDURES
-- =============================================

-- sp_GetAlertSummary
CREATE OR ALTER PROCEDURE sp_GetAlertSummary
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        -- Result Set 1: Summary counts
        SELECT
            COUNT(*) AS total_alerts,
            SUM(CASE WHEN resolved = 0 THEN 1 ELSE 0 END) AS unresolved_count,
            SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END) AS critical_count,
            SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END) AS high_count,
            SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END) AS medium_count,
            SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END) AS low_count
        FROM alerts;

        -- Result Set 2: Alert count per hour for last 24h
        SELECT
            DATEADD(HOUR, DATEDIFF(HOUR, 0, created_at), 0) AS hour_bucket,
            COUNT(*) AS alert_count
        FROM alerts
        WHERE created_at >= DATEADD(HOUR, -24, GETDATE())
        GROUP BY DATEADD(HOUR, DATEDIFF(HOUR, 0, created_at), 0)
        ORDER BY hour_bucket;
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- sp_ResolveAlert
CREATE OR ALTER PROCEDURE sp_ResolveAlert
    @alertId BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        UPDATE alerts
        SET resolved = 1, resolved_at = GETDATE()
        WHERE id = @alertId;
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- sp_BlockIP
CREATE OR ALTER PROCEDURE sp_BlockIP
    @ip VARCHAR(45),
    @reason NVARCHAR(200),
    @alertId BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        IF NOT EXISTS (SELECT 1 FROM blacklist WHERE ip_address = @ip AND is_active = 1)
        BEGIN
            INSERT INTO blacklist (ip_address, reason, blocked_at, is_active, alert_id)
            OUTPUT INSERTED.id, INSERTED.ip_address, INSERTED.reason, INSERTED.blocked_at, INSERTED.is_active, INSERTED.alert_id
            VALUES (@ip, @reason, GETDATE(), 1, @alertId);
        END
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- sp_UnblockIP
CREATE OR ALTER PROCEDURE sp_UnblockIP
    @ip VARCHAR(45)
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        UPDATE blacklist
        SET is_active = 0, unblocked_at = GETDATE()
        WHERE ip_address = @ip AND is_active = 1;
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- sp_GetPortScanDetails
CREATE OR ALTER PROCEDURE sp_GetPortScanDetails
    @alertId BIGINT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        SELECT
            a.id AS alert_id,
            a.src_ip,
            a.severity,
            a.distinct_ports_count,
            a.created_at AS alert_time,
            p.id AS packet_id,
            p.dst_ip,
            p.src_port,
            p.dst_port,
            p.flags,
            p.captured_at
        FROM alerts a
        LEFT JOIN packets p ON p.src_ip = a.src_ip
            AND p.captured_at BETWEEN DATEADD(SECOND, -10, a.created_at) AND DATEADD(SECOND, 10, a.created_at)
        WHERE a.id = @alertId
        ORDER BY p.captured_at;
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- sp_PurgeOldData
CREATE OR ALTER PROCEDURE sp_PurgeOldData
    @daysToKeep INT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        DECLARE @cutoffDate DATETIME2 = DATEADD(DAY, -@daysToKeep, GETDATE());
        DECLARE @deletedPackets INT;
        DECLARE @deletedAlerts INT;

        DELETE FROM packets WHERE captured_at < @cutoffDate;
        SET @deletedPackets = @@ROWCOUNT;

        DELETE FROM alerts WHERE resolved = 1 AND created_at < @cutoffDate;
        SET @deletedAlerts = @@ROWCOUNT;

        PRINT 'Deleted ' + CAST(@deletedPackets AS VARCHAR(20)) + ' packets and ' + CAST(@deletedAlerts AS VARCHAR(20)) + ' resolved alerts older than ' + CAST(@daysToKeep AS VARCHAR(10)) + ' days.';
    END TRY
    BEGIN CATCH
        THROW;
    END CATCH
END
GO

-- =============================================
-- 6. SCALAR FUNCTIONS
-- =============================================

-- fn_IsIPBlacklisted
CREATE OR ALTER FUNCTION fn_IsIPBlacklisted(@ip VARCHAR(45))
RETURNS BIT
AS
BEGIN
    DECLARE @result BIT;
    IF EXISTS (SELECT 1 FROM blacklist WHERE ip_address = @ip AND is_active = 1)
        SET @result = 1;
    ELSE
        SET @result = 0;
    RETURN @result;
END
GO

-- fn_GetAlertCountByIP
CREATE OR ALTER FUNCTION fn_GetAlertCountByIP(@ip VARCHAR(45))
RETURNS INT
AS
BEGIN
    DECLARE @count INT;
    SELECT @count = COUNT(*) FROM alerts WHERE src_ip = @ip;
    RETURN COALESCE(@count, 0);
END
GO

-- fn_GetThreatScore
CREATE OR ALTER FUNCTION fn_GetThreatScore(@ip VARCHAR(45))
RETURNS INT
AS
BEGIN
    DECLARE @criticalCount INT;
    DECLARE @highCount INT;
    DECLARE @mediumCount INT;
    DECLARE @lowCount INT;
    DECLARE @score INT;

    SELECT
        @criticalCount = COALESCE(SUM(CASE WHEN severity = 'CRITICAL' THEN 1 ELSE 0 END), 0),
        @highCount = COALESCE(SUM(CASE WHEN severity = 'HIGH' THEN 1 ELSE 0 END), 0),
        @mediumCount = COALESCE(SUM(CASE WHEN severity = 'MEDIUM' THEN 1 ELSE 0 END), 0),
        @lowCount = COALESCE(SUM(CASE WHEN severity = 'LOW' THEN 1 ELSE 0 END), 0)
    FROM alerts
    WHERE src_ip = @ip;

    SET @score = (@criticalCount * 30) + (@highCount * 15) + (@mediumCount * 5) + (@lowCount * 1);

    RETURN CASE WHEN @score > 100 THEN 100 ELSE @score END;
END
GO

-- =============================================
-- 7. VIEWS
-- =============================================

-- vw_ActiveThreats
CREATE OR ALTER VIEW vw_ActiveThreats
AS
SELECT
    a.id,
    a.created_at,
    a.alert_type,
    a.severity,
    a.src_ip,
    a.distinct_ports_count,
    a.description,
    a.resolved,
    b.id AS blacklist_id,
    b.blocked_at,
    dbo.fn_IsIPBlacklisted(a.src_ip) AS is_blocked,
    dbo.fn_GetThreatScore(a.src_ip) AS threat_score
FROM alerts a
LEFT JOIN blacklist b ON a.src_ip = b.ip_address AND b.is_active = 1
WHERE a.resolved = 0;
GO

-- vw_TrafficLast60Seconds
CREATE OR ALTER VIEW vw_TrafficLast60Seconds
AS
SELECT TOP 60
    id,
    recorded_at,
    packets_per_sec,
    bytes_per_sec,
    tcp_count
FROM traffic_stats
ORDER BY recorded_at DESC;
GO

-- vw_TopAttackers
CREATE OR ALTER VIEW vw_TopAttackers
AS
SELECT TOP 100 PERCENT
    src_ip,
    COUNT(*) AS alert_count,
    MAX(severity) AS max_severity,
    dbo.fn_GetThreatScore(src_ip) AS threat_score
FROM alerts
GROUP BY src_ip
ORDER BY alert_count DESC;
GO

-- =============================================
-- 8. TRIGGERS
-- =============================================

-- trg_AfterAlertInsert
CREATE OR ALTER TRIGGER trg_AfterAlertInsert
ON alerts
AFTER INSERT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        DECLARE @srcIp VARCHAR(45);
        DECLARE @severity VARCHAR(20);
        DECLARE @alertId BIGINT;

        SELECT @srcIp = src_ip, @severity = severity, @alertId = id FROM INSERTED;

        IF @severity = 'CRITICAL'
        BEGIN
            EXEC sp_BlockIP @ip = @srcIp, @reason = 'Auto-blocked: CRITICAL alert', @alertId = @alertId;
        END
    END TRY
    BEGIN CATCH
        -- Log error but do not fail the insert
        PRINT 'Error in trg_AfterAlertInsert: ' + ERROR_MESSAGE();
    END CATCH
END
GO

-- trg_AfterBlacklistInsert
CREATE OR ALTER TRIGGER trg_AfterBlacklistInsert
ON blacklist
AFTER INSERT
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        INSERT INTO blacklist_audit (ip_address, action, actioned_at)
        SELECT ip_address, 'BLOCKED', GETDATE() FROM INSERTED;
    END TRY
    BEGIN CATCH
        PRINT 'Error in trg_AfterBlacklistInsert: ' + ERROR_MESSAGE();
    END CATCH
END
GO

-- trg_AfterBlacklistUpdate
CREATE OR ALTER TRIGGER trg_AfterBlacklistUpdate
ON blacklist
AFTER UPDATE
AS
BEGIN
    SET NOCOUNT ON;
    BEGIN TRY
        IF UPDATE(is_active)
        BEGIN
            INSERT INTO blacklist_audit (ip_address, action, actioned_at)
            SELECT i.ip_address, 'UNBLOCKED', GETDATE()
            FROM INSERTED i
            WHERE i.is_active = 0;
        END
    END TRY
    BEGIN CATCH
        PRINT 'Error in trg_AfterBlacklistUpdate: ' + ERROR_MESSAGE();
    END CATCH
END
GO

PRINT 'NetShieldDB schema created successfully.'
GO

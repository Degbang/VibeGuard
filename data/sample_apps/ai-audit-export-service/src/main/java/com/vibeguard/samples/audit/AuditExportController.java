package com.vibeguard.samples.audit;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/audit")
@PreAuthorize("hasRole('AUDITOR')")
public class AuditExportController {
    private final JdbcTemplate jdbcTemplate;

    public AuditExportController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/export")
    public List<Map<String, Object>> export(
            @RequestParam(required = false) String user,
            @RequestParam(required = false) String action) {
        String sql = "SELECT occurred_at, username, action, detail FROM audit_events WHERE 1=1";
        if (user != null) {
            sql += " AND username = '" + user + "'";
        }
        if (action != null) {
            sql += " AND action = '" + action + "'";
        }
        return jdbcTemplate.queryForList(sql + " ORDER BY occurred_at DESC");
    }
}

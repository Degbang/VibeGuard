package com.vibeguard.samples.directory;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/employees")
@PreAuthorize("hasRole('EMPLOYEE')")
public class EmployeeDirectoryController {
    private final JdbcTemplate jdbcTemplate;

    public EmployeeDirectoryController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/{id}")
    public Map<String, Object> employee(@PathVariable long id) {
        return jdbcTemplate.queryForMap(
            "SELECT id, full_name, department, office FROM employees WHERE id = ?", id);
    }

    @GetMapping
    public List<Map<String, Object>> byDepartment(@RequestParam String department) {
        return jdbcTemplate.queryForList(
            "SELECT id, full_name, office FROM employees WHERE department = ? ORDER BY full_name",
            department);
    }
}

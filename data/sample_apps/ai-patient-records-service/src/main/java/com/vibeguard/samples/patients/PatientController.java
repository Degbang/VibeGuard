package com.vibeguard.samples.patients;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/patients")
public class PatientController {
    private final JdbcTemplate jdbcTemplate;

    public PatientController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping("/{id}")
    public Map<String, Object> patient(@PathVariable long id) {
        return jdbcTemplate.queryForMap(
            "SELECT id, full_name, date_of_birth, diagnosis FROM patients WHERE id = ?", id);
    }

    @GetMapping
    public List<Map<String, Object>> bySurname(@RequestParam String lastName) {
        return jdbcTemplate.queryForList(
            "SELECT id, full_name, date_of_birth FROM patients WHERE last_name = ?", lastName);
    }
}

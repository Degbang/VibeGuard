package com.vibeguard.samples.events;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/events")
public class EventController {
    private final JdbcTemplate jdbcTemplate;

    public EventController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping
    public List<Map<String, Object>> upcoming(@RequestParam String from) {
        return jdbcTemplate.queryForList(
            "SELECT id, title, starts_at FROM events WHERE starts_at >= CAST(? AS timestamp) ORDER BY starts_at",
            from);
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody EventRequest request) {
        jdbcTemplate.update("INSERT INTO events (title, starts_at) VALUES (?, ?)",
            request.title(), request.startsAt());
        return Map.of("status", "created");
    }
}

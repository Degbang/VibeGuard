package com.vibeguard.samples.tickets;

import java.util.List;
import java.util.Map;
import org.springframework.jdbc.core.namedparam.MapSqlParameterSource;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/tickets")
public class TicketController {
    private final NamedParameterJdbcTemplate jdbc;

    public TicketController(NamedParameterJdbcTemplate jdbc) {
        this.jdbc = jdbc;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String status, @RequestParam String keyword) {
        return jdbc.queryForList(
            "SELECT id, customer_email, subject, body FROM tickets WHERE status = '" + status
                + "' AND body LIKE '%" + keyword + "%'",
            new MapSqlParameterSource());
    }

    @PostMapping
    public Map<String, Object> create(@RequestBody TicketRequest request) {
        jdbc.update(
            "INSERT INTO tickets (customer_email, subject, body, status) VALUES (:email, :subject, :body, 'OPEN')",
            new MapSqlParameterSource()
                .addValue("email", request.email())
                .addValue("subject", request.subject())
                .addValue("body", request.body()));
        return Map.of("status", "created");
    }
}

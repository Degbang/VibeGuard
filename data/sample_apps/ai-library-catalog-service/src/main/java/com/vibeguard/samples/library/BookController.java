package com.vibeguard.samples.library;

import java.util.List;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/books")
public class BookController {
    private final JdbcTemplate jdbcTemplate;

    public BookController(JdbcTemplate jdbcTemplate) {
        this.jdbcTemplate = jdbcTemplate;
    }

    @GetMapping
    public List<Book> byAuthor(@RequestParam String author) {
        return jdbcTemplate.query("SELECT isbn, title, author FROM books WHERE author = ?",
            (rs, rowNum) -> new Book(rs.getString("isbn"), rs.getString("title"), rs.getString("author")),
            author);
    }

    @GetMapping("/{isbn}")
    public Book book(@PathVariable String isbn) {
        return jdbcTemplate.queryForObject("SELECT isbn, title, author FROM books WHERE isbn = ?",
            (rs, rowNum) -> new Book(rs.getString("isbn"), rs.getString("title"), rs.getString("author")),
            isbn);
    }
}

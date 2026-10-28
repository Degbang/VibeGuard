package com.vibeguard.samples.customers;

import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/customers")
public class CustomerSearchController {
    private final CustomerRepository repository;

    public CustomerSearchController(CustomerRepository repository) {
        this.repository = repository;
    }

    @GetMapping("/search")
    public List<Map<String, Object>> search(@RequestParam String name) {
        return repository.searchByName(name);
    }
}

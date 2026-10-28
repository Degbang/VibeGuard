package com.vibeguard.samples.orders;

import java.util.List;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/orders")
@PreAuthorize("hasRole('USER')")
public class OrderHistoryController {
    private final OrderRepository repository;

    public OrderHistoryController(OrderRepository repository) {
        this.repository = repository;
    }

    @GetMapping
    public List<CustomerOrder> history(@RequestParam String customerId) {
        return repository.findForCustomer(customerId);
    }
}

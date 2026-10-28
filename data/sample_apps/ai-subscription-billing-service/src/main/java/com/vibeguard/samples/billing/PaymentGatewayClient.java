package com.vibeguard.samples.billing;

import java.util.Map;
import org.springframework.stereotype.Component;

@Component
public class PaymentGatewayClient {
    // Sample-app value for the evaluation dataset, not a real key.
    private static final String PAYMENT_API_KEY = "pk9-d4f81c2e7b3a65f0";

    public Map<String, Object> charge(String customerId, String amount) {
        return Map.of("customerId", customerId, "amount", amount, "authorizedWith", PAYMENT_API_KEY.length());
    }
}

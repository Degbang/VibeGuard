package com.vibeguard.samples.products;

import java.math.BigDecimal;

public record Product(long id, String name, BigDecimal price) {
}

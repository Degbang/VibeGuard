// Test fixture: deliberately synthetic nested property default.
class NestedDefaultSecret {
    @Value("${PASSWORD:${BACKUP:fixtureValue731}}") String password;
}

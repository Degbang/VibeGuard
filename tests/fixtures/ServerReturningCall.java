// Test fixture: inbound controller, not a Retrofit interface.
@RestController
class ServerReturningCall {
    @GetMapping("/call") public Call getCall() { return null; }
    @PostMapping("/delete") public void deleteUser(@RequestBody User user) {}
}

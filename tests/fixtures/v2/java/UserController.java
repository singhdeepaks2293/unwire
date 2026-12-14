package demo;
import org.springframework.web.bind.annotation.*;
import org.springframework.kafka.annotation.KafkaListener;
@RestController
@RequestMapping("/api/users")
public class UserController {
  private final UserService userService;
  public UserController(UserService userService) { this.userService = userService; }
  @GetMapping("/list")
  public String list() { return userService.list(); }
  @KafkaListener(topics = "user.created.v1")
  public void onCreated(String msg) {}
}

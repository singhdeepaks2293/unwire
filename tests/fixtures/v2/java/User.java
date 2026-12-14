package demo;
import jakarta.persistence.*;
@Entity
@Table(name = "app_users")
public class User { @Id public Long id; }
interface UserRepository extends JpaRepository<User, Long> {}

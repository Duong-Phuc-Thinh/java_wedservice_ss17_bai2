# Bai 2 - Bao mat API quan ly hang ton kho bang JWT

## Phan 1 - Phan tich logic

Loi nam o viec `JwtAuthenticationFilter` goi `tokenProvider.validateToken(jwt, null)`. Neu `JwtTokenProvider` duoc viet theo mau co so sanh username trong token voi `userDetails.getUsername()`, viec truyen `null` lam provider khong co du lieu nguoi dung de doi chieu. Ket qua la token hop le ve chu ky van co the bi tra ve `false` hoac nem exception, nen `Authentication` khong duoc dua vao `SecurityContextHolder`.

Quy trinh dung la: lay JWT tu header `Authorization`, doc username tu JWT, tai `UserDetails` bang `UserDetailsService`, sau do goi `validateToken(jwt, userDetails)`. Khi token hop le va username trung khop, filter tao `UsernamePasswordAuthenticationToken`, gan details cua request, va dua vao `SecurityContextHolder`. Filter nay duoc cau hinh chay truoc `UsernamePasswordAuthenticationFilter`.

## Phan 2 - Cach chay

```bash
.\mvnw.cmd test
.\mvnw.cmd spring-boot:run
```

Tai khoan mau:

| Username | Password | Role |
| --- | --- | --- |
| user | 123456 | ROLE_USER |
| admin | 123456 | ROLE_ADMIN |

Login:

```http
POST http://localhost:8080/api/v1/auth/login
Content-Type: application/json

{
  "username": "admin",
  "password": "123456"
}
```

Goi API hang ton kho:

```http
POST http://localhost:8080/api/v1/inventory/products
Authorization: Bearer <JWT>
Content-Type: application/json

{
  "name": "Popcorn",
  "quantity": 100
}
```

API quan ly hang ton kho yeu cau JWT hop le va role `ROLE_ADMIN`.

package com.example.ss17jwt;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

@SpringBootTest
@AutoConfigureMockMvc
class Ss17JwtSecurityApplicationTests {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private ObjectMapper objectMapper;

    @Test
    void publicEndpointAllowsAnonymousAccess() throws Exception {
        mockMvc.perform(get("/api/v1/test/all"))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("public")));
    }

    @Test
    void loginReturnsJwtWithRoleClaims() throws Exception {
        mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "username": "user",
                      "password": "123456"
                    }
                    """))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.tokenType").value("Bearer"))
            .andExpect(jsonPath("$.accessToken").isNotEmpty())
            .andExpect(jsonPath("$.username").value("user"))
            .andExpect(jsonPath("$.roles[0]").value("ROLE_USER"));
    }

    @Test
    void userTokenCanAccessUserEndpointButCannotAccessAdminEndpoint() throws Exception {
        String userToken = loginAndExtractToken("user", "123456");

        mockMvc.perform(get("/api/v1/test/user")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
            .andExpect(status().isOk());

        mockMvc.perform(get("/api/v1/test/admin")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken))
            .andExpect(status().isForbidden())
            .andExpect(jsonPath("$.message").value("Ban khong co quyen truy cap tai nguyen nay"));
    }

    @Test
    void adminTokenCanAccessAdminEndpoint() throws Exception {
        String adminToken = loginAndExtractToken("admin", "123456");

        mockMvc.perform(get("/api/v1/test/admin")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("admin")));
    }

    @Test
    void inventoryManagementRequiresJwtAndAdminRole() throws Exception {
        String requestBody = """
            {
              "name": "Popcorn",
              "quantity": 100
            }
            """;

        mockMvc.perform(post("/api/v1/inventory/products")
                .contentType(MediaType.APPLICATION_JSON)
                .content(requestBody))
            .andExpect(status().isUnauthorized());

        String userToken = loginAndExtractToken("user", "123456");
        mockMvc.perform(post("/api/v1/inventory/products")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + userToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(requestBody))
            .andExpect(status().isForbidden());

        String adminToken = loginAndExtractToken("admin", "123456");
        mockMvc.perform(post("/api/v1/inventory/products")
                .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                .contentType(MediaType.APPLICATION_JSON)
                .content(requestBody))
            .andExpect(status().isOk())
            .andExpect(content().string(containsString("Popcorn")));
    }

    @Test
    void invalidJwtReturnsUnauthorizedMessage() throws Exception {
        mockMvc.perform(get("/api/v1/test/user")
                .header(HttpHeaders.AUTHORIZATION, "Bearer invalid.jwt.token"))
            .andExpect(status().isUnauthorized())
            .andExpect(jsonPath("$.message").value("JWT sai dinh dang"));
    }

    private String loginAndExtractToken(String username, String password) throws Exception {
        String json = mockMvc.perform(post("/api/v1/auth/login")
                .contentType(MediaType.APPLICATION_JSON)
                .content("""
                    {
                      "username": "%s",
                      "password": "%s"
                    }
                    """.formatted(username, password)))
            .andExpect(status().isOk())
            .andReturn()
            .getResponse()
            .getContentAsString();

        JsonNode response = objectMapper.readTree(json);
        return response.get("accessToken").asText();
    }
}

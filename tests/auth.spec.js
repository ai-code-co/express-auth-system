const { test, expect } = require("@playwright/test");
// const { request } = require("express");
// const { refresh } = require("../src/controllers/refreshcontroller");

test.describe("Auth API", () => {
  // signup
  //   test("signup a new user", async ({ request }) => {
  //     const email = `tusharrajput2002@gmail.com`; // whitelisted email on mailgun
  //     const password = "Test123!";

  //     const response = await request.post(
  //       "http://localhost:5000/api/auth/signup",
  //       {
  //         data: { email, password },
  //       },
  //     );

  //     expect(response.status()).toBe(201);

  //     const body = await response.json();
  //     expect(body.message).toBe("Account created. Please verify your email.");
  //   });

  // signin
  //   test("signin a user", async ({ request }) => {
  //     const email = "tusharrajput2002@gmail.com";
  //     const password = "tushar123";

  //     const response = await request.post(
  //       "http://localhost:5000/api/auth/signin",
  //       {
  //         data: { email, password },
  //       },
  //     );
  //     console.log(response);

  //     expect(response.status()).toBe(200);

  //     const body = await response.json();
  //     expect(body.message).toBe("Signin successful");

  //     // Get cookies
  //     const setCookieHeader = response.headers()["set-cookie"];
  //     expect(setCookieHeader).toBeDefined();

  //     // Split into array (works for multiple cookies)
  //     const cookies = setCookieHeader.split(/\r?\n/);

  //     expect(cookies).toEqual(
  //       expect.arrayContaining([
  //         expect.stringContaining("accessToken="),
  //         expect.stringContaining("refreshToken="),
  //       ]),
  //     );
  //   });

  // logout
  test("logout a user", async ({ request }) => {
    const email = "tusharrajput2002@gmail.com";
    const password = "tushar123";

    // signin to get cookies
    const signinResponse = await request.post(
      "http://localhost:5000/api/auth/signin",
      { data: { email, password } },
    );
    expect(signinResponse.status()).toBe(200);

    const setCookieHeader = signinResponse.headers()["set-cookie"];
    expect(setCookieHeader).toBeDefined();

    const cookies = setCookieHeader.split(/\r?\n/);

    const logoutResponse = await request.post(
      "http://localhost:5000/api/auth/logout",
      {
        headers: {
          cookie: cookies.join("; "),
        },
      },
    );

    expect(logoutResponse.status()).toBe(200);

    const body = await logoutResponse.json();
    expect(body.message).toBe("Logged out successfully");
  });
});

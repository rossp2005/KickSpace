BASE_URL = "http://127.0.0.1:5000"


# Test that the homepage loads correctly
def test_homepage(page):
    page.goto(BASE_URL)

    assert page.title() == "KickSpace"
    assert "Welcome to KickSpace" in page.locator("body").inner_text()


# Test that a new user can register
def test_registration(page):
    page.goto(BASE_URL + "/register")

    page.fill("#username", "testuser")
    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.click("button[type='submit']")

    assert page.url == BASE_URL + "/login"


# Test that incorrect login details are rejected
def test_invalid_login(page):
    page.goto(BASE_URL + "/login")

    page.fill("#email", "invalid@example.com")
    page.fill("#password", "WrongPassword123!")
    page.click("button[type='submit']")

    assert "Invalid email or password" in page.locator("body").inner_text()
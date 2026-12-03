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
    # Test that a registered user can log in
def test_valid_login(page):
    page.goto(BASE_URL + "/login")

    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.click("button[type='submit']")

    assert page.url == BASE_URL + "/"
    assert "Logout" in page.locator("body").inner_text()


# Test that a user can log out
def test_logout(page):
    page.goto(BASE_URL + "/login")

    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.click("button[type='submit']")

    page.get_by_role("button", name="Logout").click()

    assert page.url == BASE_URL + "/"
    assert page.locator("a[href='/login']").is_visible()
    # Test that a user can create, search for and delete a post
def test_blog_post(page):
    page.goto(BASE_URL + "/login")

    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.click("button[type='submit']")

    # Create a new post
    page.goto(BASE_URL + "/create")
    page.fill("#title", "Kickboxing Training")
    page.fill("#content", "This is an automated test post.")
    page.get_by_role("button", name="Publish Post").click()

    assert "Kickboxing Training" in page.locator("body").inner_text()

    # Search for the post
    page.fill("input[name='search']", "Kickboxing Training")
    page.get_by_role("button", name="Search", exact=True).click()

    assert "This is an automated test post." in page.locator("body").inner_text()

    # Delete the post
    page.get_by_role("button", name="Delete Post").click()

    assert "This is an automated test post." not in page.locator("body").inner_text()

    # Test duplicate registration
def test_duplicate_registration(page):
    page.goto(BASE_URL + "/register")

    page.fill("#username", "testuser")
    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.get_by_role("button", name="Register", exact=True).click()

    assert page.get_by_text("Username or email already exists").is_visible()


# Test access without logging in
def test_unauthorised_access(page):
    page.goto(BASE_URL + "/create")

    assert page.url == BASE_URL + "/login"


# Test access after logging out
def test_access_after_logout(page):
    page.goto(BASE_URL + "/login")

    page.fill("#email", "testuser@example.com")
    page.fill("#password", "TestPassword123!")
    page.get_by_role("button", name="Login", exact=True).click()

    assert page.get_by_role("button", name="Logout").is_visible()

    page.get_by_role("button", name="Logout").click()

    page.goto(BASE_URL + "/create")

    assert page.url == BASE_URL + "/login"
    
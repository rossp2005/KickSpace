
function showPreview() {

    // Get the details from the URL fragment
    let details = new URLSearchParams(location.hash.substring(1));

    let title = details.get("title") || "";
    let content = details.get("content") || "";

    document.getElementById("previewTitle").textContent = title;

    // Display the content as text instead of HTML
    document.getElementById("previewContent").textContent = content;
}

document.getElementById("previewButton").addEventListener("click", function() {

    // Get the details entered by the user
    let details = new URLSearchParams();

    details.set("title", document.getElementById("title").value);
    details.set("content", document.getElementById("content").value);

    location.hash = details.toString();

    showPreview();
});

// Update the preview if the URL fragment changes
window.addEventListener("hashchange", showPreview);

showPreview();

document.addEventListener('DOMContentLoaded', function() {
  const body = document.querySelector("body"),
        sidebar = body.querySelector(".sidebar"),
        toggle = body.querySelector(".toggle"),
        searchBtn = body.querySelector(".search-box");

  // Light mode only: dark mode feature removed
  body.classList.remove("dark");
  localStorage.removeItem('darkMode');
  body.querySelectorAll(".sidebar .mode").forEach(el => el.remove());

  if (toggle && sidebar) {
      toggle.addEventListener("click", () => {
          sidebar.classList.toggle("close");
      });
  }

  if (searchBtn && sidebar) {
      searchBtn.addEventListener("click", () => {
          sidebar.classList.remove("close");
      });
  }
});

// Search function for phishing URLs
function searchPhishing() {
    var query = document.getElementById("searchInput").value;
    if (query.trim() !== "") {
        window.location.href = "/search?q=" + encodeURIComponent(query);
    }
}

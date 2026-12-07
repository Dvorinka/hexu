const theme = localStorage.getItem("hexu-theme") === "ink" ? "ink" : "paper";
document.documentElement.dataset.theme = theme;
const meta = document.querySelector('meta[name="theme-color"]');
if (meta) meta.setAttribute("content", theme === "ink" ? "#0b0c0e" : "#f5f4ef");

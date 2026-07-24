const searchInput = document.getElementById("wire-search");
const filterChips = document.querySelectorAll(".filter-chip");
const wireRows = document.querySelectorAll("#wire-list .wire-row");
const wireEmpty = document.getElementById("wire-empty");
const wireStatus = document.getElementById("wire-status");

let activeType = "all";

filterChips.forEach((chip) => {
  chip.addEventListener("click", () => {
    filterChips.forEach((c) => c.classList.remove("is-active"));
    chip.classList.add("is-active");
    activeType = chip.dataset.filterType;
    applyFilters();
  });
});

searchInput.addEventListener("input", applyFilters);

function applyFilters() {
  const query = searchInput.value.trim().toLowerCase();
  let visibleCount = 0;

  wireRows.forEach((row) => {
    const matchesType = activeType === "all" || row.dataset.type === activeType;
    const matchesQuery = !query || row.dataset.search.includes(query);
    const show = matchesType && matchesQuery;

    row.classList.toggle("hidden", !show);
    if (show) visibleCount += 1;
  });

  wireEmpty.classList.toggle("hidden", visibleCount !== 0);
  wireStatus.textContent = `Showing ${visibleCount} of ${wireRows.length}`;
}

applyFilters();

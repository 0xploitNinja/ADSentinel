"use strict";

document.addEventListener("DOMContentLoaded", () => {
    const search = document.getElementById("finding-search");
    const severity = document.getElementById("severity-filter");
    const status = document.getElementById("status-filter");
    const category = document.getElementById("category-filter");
    const counter = document.getElementById("finding-counter");
    const reset = document.getElementById("reset-filters");

    const findings = Array.from(
        document.querySelectorAll(".finding-card")
    );

    function applyFilters() {
        const query = search.value.trim().toLowerCase();
        let visible = 0;

        for (const finding of findings) {
            const matchesSearch =
                finding.textContent.toLowerCase().includes(query);

            const matchesSeverity =
                !severity.value ||
                finding.dataset.severity === severity.value;

            const matchesStatus =
                !status.value ||
                finding.dataset.status === status.value;

            const matchesCategory =
                !category.value ||
                finding.dataset.category === category.value;

            const matches =
                matchesSearch &&
                matchesSeverity &&
                matchesStatus &&
                matchesCategory;

            finding.hidden = !matches;

            if (matches) {
                visible += 1;
            }
        }

        counter.textContent =
            `Showing ${visible} of ${findings.length} controls`;
    }

    search.addEventListener("input", applyFilters);
    severity.addEventListener("change", applyFilters);
    status.addEventListener("change", applyFilters);
    category.addEventListener("change", applyFilters);

    reset.addEventListener("click", () => {
        search.value = "";
        severity.value = "";
        status.value = "";
        category.value = "";

        applyFilters();
    });

    applyFilters();
});

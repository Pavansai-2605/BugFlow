(() => {
    const getToken = () => sessionStorage.getItem("bugflow_token");

    window.bugflowToken = getToken();

    // -------------------- API HELPER --------------------

    window.apiFetch = async (url, options = {}) => {
        const headers = new Headers(options.headers || {});
        const token = getToken();

        if (token) {
            headers.set("Authorization", `Bearer ${token}`);
        }

        const isFormData =
            typeof FormData !== "undefined" &&
            options.body instanceof FormData;

        if (
            options.body &&
            !isFormData &&
            !headers.has("Content-Type")
        ) {
            headers.set("Content-Type", "application/json");
        }

        const response = await fetch(url, {
            ...options,
            headers
        });

        if (response.status === 401 || response.status === 422) {
            sessionStorage.removeItem("bugflow_token");
            window.location.replace("/");
            throw new Error("Please sign in again.");
        }

        const data = await response.json().catch(() => ({}));

        if (!response.ok) {
            throw new Error(data.message || "The request failed.");
        }

        return data;
    };


    // -------------------- AUTHENTICATION AND NAVIGATION --------------------

    window.bugflowReady = (async () => {
        const token = getToken();

        if (!token) {
            window.location.replace("/");
            return null;
        }

        let user;

        try {
            user = await window.apiFetch("/api/profile");

            document.body.dataset.role = user.role
                .toLowerCase()
                .replace(/\s+/g, "-");

        } catch (error) {
            console.error("Profile loading failed:", error);
            return null;
        }

        const expectedRole = document.body.dataset.expectedRole;

        if (expectedRole && user.role !== expectedRole) {
            window.location.replace(user.dashboard_url);
            return null;
        }

        const home = user.dashboard_url;

        // -------------------- ROLE-BASED MENUS --------------------

        const commonSprintLinks = [
            ["Sprints", "/sprints"],
            ["Backlog", "/backlog"]
        ];

        
const menus = {
    "Admin": [
        ["Dashboard", home],
        ["Projects", "/projects"],
        ["Issues", "/issues"],
        ...commonSprintLinks,
        ["Users", "/users"],
        ["Reports", "/reports"],
        ["Analytics", "/analytics"],
        ["Database", "/database"]
    ],

    "Project Manager": [
        ["Dashboard", home],
        ["Projects", "/projects"],
        ["Issues", "/issues"],
        ...commonSprintLinks,
        ["Reports", "/reports"],
        ["Analytics", "/analytics"]
    ],

    "Developer": [
        ["Dashboard", home],
        ["My Issues", "/issues"],
        ...commonSprintLinks,
        ["Projects", "/projects"],
        ["Comments", "/comments"],
        ["Analytics", "/analytics"]
    ],

    "Tester": [
        ["Dashboard", home],
        ["Reported Issues", "/issues"],
        ...commonSprintLinks,
        ["My Tests", "/my-tests"],
        ["Reports", "/reports"],
        ["Analytics", "/analytics"]
    ]
};


        // -------------------- USER DETAILS --------------------

        const userBadge = document.getElementById("userBadge");

        if (userBadge) {
            userBadge.textContent = `${user.full_name} · ${user.role}`;
        }


        // -------------------- GENERATE SIDEBAR --------------------

        const nav = document.getElementById("sidebarNav");

        if (nav) {
            nav.replaceChildren();

            const currentPath = window.location.pathname;

            for (const [label, href] of menus[user.role] || []) {
                const link = document.createElement("a");

                link.className = "nav-item";
                link.href = href;
                link.textContent = label;

                const isDashboard =
                    label === "Dashboard" &&
                    (
                        currentPath.endsWith("-dashboard") ||
                        currentPath === "/dashboard"
                    );

                const isIssuePage =
                    href === "/issues" &&
                    (
                        currentPath === "/issues" ||
                        currentPath.startsWith("/issues/")
                    );

                const isExactPage = currentPath === href;

                if (isDashboard || isIssuePage || isExactPage) {
                    link.classList.add("active");
                    link.setAttribute("aria-current", "page");
                }

                nav.appendChild(link);
            }
        }

        return user;
    })();


    // -------------------- LOGOUT --------------------

    document.getElementById("logoutButton")?.addEventListener("click", () => {
        sessionStorage.removeItem("bugflow_token");
        window.location.replace("/");
    });

})();
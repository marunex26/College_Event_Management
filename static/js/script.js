function applyCampVerseTheme(theme) {
    const isLight = theme === 'light';
    if (document.body) {
        document.body.classList.toggle('light-theme', isLight);
    }
    const btn = document.getElementById('themeToggleBtn');
    if (btn) {
        btn.textContent = isLight ? '🌙 Dark' : '☀️ Light';
    }
}

function toggleCampVerseTheme() {
    const isCurrentlyLight = document.body && document.body.classList.contains('light-theme');
    const nextTheme = isCurrentlyLight ? 'dark' : 'light';
    localStorage.setItem('campverse_home_theme', nextTheme);
    applyCampVerseTheme(nextTheme);
}

function toggleHomeTheme() {
    toggleCampVerseTheme();
}

(function initCampVerseTheme() {
    const savedTheme = localStorage.getItem('campverse_home_theme') || 'dark';
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            applyCampVerseTheme(localStorage.getItem('campverse_home_theme') || 'dark');
        });
    } else {
        applyCampVerseTheme(savedTheme);
    }
})();

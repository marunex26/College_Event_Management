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

function showCampVerseConfirm(options) {
    const opts = typeof options === 'string' ? { message: options } : (options || {});
    const title = opts.title || 'Confirm Action';
    const message = opts.message || 'Are you sure you want to continue?';
    const confirmText = opts.confirmText || 'Yes, Confirm';
    const cancelText = opts.cancelText || 'Cancel';
    const confirmClass = opts.confirmClass || 'btn-danger';
    const onConfirm = typeof opts.onConfirm === 'function' ? opts.onConfirm : function () {};

    if (typeof bootstrap === 'undefined' || !bootstrap.Modal) {
        if (window.confirm(message)) {
            onConfirm();
        }
        return;
    }

    let modalEl = document.getElementById('campverseConfirmModal');
    if (!modalEl) {
        modalEl = document.createElement('div');
        modalEl.className = 'modal fade';
        modalEl.id = 'campverseConfirmModal';
        modalEl.tabIndex = -1;
        modalEl.setAttribute('aria-hidden', 'true');
        modalEl.innerHTML = `
            <div class="modal-dialog modal-dialog-centered">
                <div class="modal-content campverse-confirm-content">
                    <div class="modal-header border-bottom border-secondary">
                        <h5 class="modal-title" id="campverseConfirmTitle" style="font-family: 'Orbitron', sans-serif;"></h5>
                        <button type="button" class="btn-close btn-close-white" data-bs-dismiss="modal" aria-label="Close"></button>
                    </div>
                    <div class="modal-body">
                        <p class="mb-0" id="campverseConfirmMessage" style="white-space: pre-line;"></p>
                    </div>
                    <div class="modal-footer border-top border-secondary">
                        <button type="button" class="btn btn-secondary" data-bs-dismiss="modal" id="campverseConfirmCancelBtn"></button>
                        <button type="button" class="btn" id="campverseConfirmOkBtn"></button>
                    </div>
                </div>
            </div>
        `;
    }
    if (document.body && modalEl.parentElement !== document.body) {
        document.body.appendChild(modalEl);
    }

    const titleEl = modalEl.querySelector('#campverseConfirmTitle');
    const msgEl = modalEl.querySelector('#campverseConfirmMessage');
    const cancelBtn = modalEl.querySelector('#campverseConfirmCancelBtn');
    const okBtn = modalEl.querySelector('#campverseConfirmOkBtn');

    titleEl.textContent = title;
    msgEl.textContent = message;
    cancelBtn.textContent = cancelText;
    okBtn.textContent = confirmText;
    okBtn.className = 'btn ' + confirmClass;

    const hiddenParentModals = [];
    document.querySelectorAll('.modal.show').forEach(function (m) {
        if (m !== modalEl) {
            hiddenParentModals.push(m);
            m.style.visibility = 'hidden';
        }
    });

    let confirmed = false;
    const modal = bootstrap.Modal.getOrCreateInstance(modalEl);
    modalEl.addEventListener('hidden.bs.modal', function onHidden() {
        modalEl.removeEventListener('hidden.bs.modal', onHidden);
        if (!confirmed) {
            hiddenParentModals.forEach(function (m) {
                m.style.visibility = '';
            });
        }
    });

    okBtn.onclick = function () {
        confirmed = true;
        modal.hide();
        onConfirm();
    };
    modal.show();
}

function campVerseConfirmSubmit(form, message, options) {
    if (!form) return false;
    const opts = Object.assign({}, options || {}, {
        message: message,
        onConfirm: function () {
            HTMLFormElement.prototype.submit.call(form);
        }
    });
    showCampVerseConfirm(opts);
    return false;
}

function campVerseConfirmLink(el, message, options) {
    if (!el || !el.href) return false;
    const targetUrl = el.href;
    const opts = Object.assign({}, options || {}, {
        message: message,
        onConfirm: function () {
            window.location.href = targetUrl;
        }
    });
    showCampVerseConfirm(opts);
    return false;
}

function campVerseConfirmButton(btn, message, options) {
    if (!btn) return false;
    if (btn.dataset.campverseConfirmed === '1') {
        btn.dataset.campverseConfirmed = '';
        return true;
    }
    const form = btn.form || btn.closest('form');
    if (!form) return false;
    const opts = Object.assign({}, options || {}, {
        message: message,
        onConfirm: function () {
            btn.dataset.campverseConfirmed = '1';
            if (typeof form.requestSubmit === 'function') {
                form.requestSubmit(btn);
            } else {
                btn.click();
            }
        }
    });
    showCampVerseConfirm(opts);
    return false;
}

function initCampVerseReportPicker(prefix) {
    const form = document.getElementById(prefix + 'ReportForm');
    const select = document.getElementById(prefix + 'ReportRangeType');
    const popover = document.getElementById(prefix + 'ReportPopover');
    const monthWrap = document.getElementById(prefix + 'MonthWrap');
    const customWrap = document.getElementById(prefix + 'CustomWrap');
    const monthInput = document.getElementById(prefix + 'RepMonth');
    const startInput = document.getElementById(prefix + 'RepStart');
    const endInput = document.getElementById(prefix + 'RepEnd');
    const okBtn = document.getElementById(prefix + 'ReportOkBtn');
    const errorEl = document.getElementById(prefix + 'ReportError');
    if (!form || !select || !popover) return;

    function syncFields(openPopover) {
        const rt = select.value;
        if (errorEl) {
            errorEl.classList.add('d-none');
            errorEl.textContent = '';
        }
        if (rt === 'all') {
            popover.classList.add('d-none');
            return;
        }
        if (monthWrap) monthWrap.classList.toggle('d-none', rt !== 'month');
        if (customWrap) customWrap.classList.toggle('d-none', rt !== 'custom');
        if (openPopover) {
            popover.classList.remove('d-none');
        }
    }

    select.addEventListener('change', function () {
        syncFields(true);
    });

    if (okBtn) {
        okBtn.addEventListener('click', function () {
            const rt = select.value;
            if (errorEl) {
                errorEl.classList.add('d-none');
                errorEl.textContent = '';
            }
            if (rt === 'month' && monthInput && !monthInput.value) {
                if (errorEl) {
                    errorEl.textContent = 'Please select a month.';
                    errorEl.classList.remove('d-none');
                }
                return;
            }
            if (rt === 'custom' && startInput && endInput) {
                if (!startInput.value || !endInput.value) {
                    if (errorEl) {
                        errorEl.textContent = 'Please select both From and To dates.';
                        errorEl.classList.remove('d-none');
                    }
                    return;
                }
                if (startInput.value > endInput.value) {
                    if (errorEl) {
                        errorEl.textContent = 'From Date cannot be after To Date.';
                        errorEl.classList.remove('d-none');
                    }
                    return;
                }
            }
            popover.classList.add('d-none');
        });
    }

    form.addEventListener('submit', function (e) {
        const rt = select.value;
        if (rt === 'custom' && (!startInput || !endInput || !startInput.value || !endInput.value || startInput.value > endInput.value)) {
            e.preventDefault();
            syncFields(true);
            if (errorEl) {
                errorEl.textContent = (!startInput.value || !endInput.value)
                    ? 'Please select both From and To dates, then click OK.'
                    : 'From Date cannot be after To Date.';
                errorEl.classList.remove('d-none');
            }
        } else if (rt === 'month' && (!monthInput || !monthInput.value)) {
            e.preventDefault();
            syncFields(true);
            if (errorEl) {
                errorEl.textContent = 'Please select a month, then click OK.';
                errorEl.classList.remove('d-none');
            }
        }
    });

    document.addEventListener('click', function (e) {
        if (!form.contains(e.target)) {
            popover.classList.add('d-none');
        }
    });

    syncFields(false);
}

document.addEventListener('show.bs.modal', function (e) {
    if (e.target && document.body && e.target.parentElement !== document.body) {
        document.body.appendChild(e.target);
    }
});

document.addEventListener('DOMContentLoaded', function () {
    initCampVerseReportPicker('rep');
    initCampVerseReportPicker('admin');
});

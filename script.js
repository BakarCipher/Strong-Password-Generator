/**
 * BakarCipher - Strong Password Generator
 * Author: Malik Abubakar Ali
 * Year: 2026
 * 
 * Provides secure, unbiased random password generation and cryptographic strength metrics.
 */

// --- Constants ---
const CHAR_SETS = {
    uppercase: 'ABCDEFGHIJKLMNOPQRSTUVWXYZ',
    lowercase: 'abcdefghijklmnopqrstuvwxyz',
    numbers: '0123456789',
    symbols: '!@#$%^&*()_+-=[]{}|;:\',.<>?/'
};

const SIMILAR_CHARS_PATTERN = /[il1Io0OL]/g;

// Eye SVG icon paths
const EYE_OPEN_PATH = `<path d="M12 4.5C7 4.5 2.73 7.61 1 12c1.73 4.39 6 7.5 11 7.5s9.27-3.11 11-7.5c-1.73-4.39-6-7.5-11-7.5zM12 17c-2.76 0-5-2.24-5-5s2.24-5 5-5 5 2.24 5 5-2.24 5-5 5zm0-8c-1.66 0-3 1.34-3 3s1.34 3 3 3 3-1.34 3-3-1.34-3-3-3z"/>`;
const EYE_CLOSED_PATH = `<path d="M12 7c2.76 0 5 2.24 5 5 0 .65-.13 1.26-.36 1.82l2.92 2.92c1.51-1.44 2.63-3.21 3.44-5.18-1.73-4.39-6-7.5-11-7.5-1.4 0-2.74.25-3.98.7l2.16 2.16C10.74 7.13 11.35 7 12 7zM2 4.27l2.28 2.28.46.46C3.08 8.3 1.78 10.02 1 12c1.73 4.39 6 7.5 11 7.5 2.2 0 4.25-.61 6-1.66l.53.53 2.2 2.2 1.41-1.41L3.41 2.86 2 4.27zM12 17c-2.76 0-5-2.24-5-5 0-.77.18-1.5.49-2.14l1.57 1.57c-.03.18-.06.37-.06.57 0 1.66 1.34 3 3 3 .2 0 .38-.03.57-.06l1.57 1.57c-.64.31-1.37.49-2.14.49zm1.33-7.62l1.69 1.69c.04-.18.06-.37.06-.57 0-1.66-1.34-3-3-3-.2 0-.39.02-.57.06z"/>`;

// --- Global State ---
let currentPassword = '';
let passwordHistory = [];
let isPasswordHidden = false;

// --- DOM Elements ---
const passwordDisplay = document.getElementById('password-display');
const lengthSlider = document.getElementById('length-slider');
const lengthNumber = document.getElementById('length-number');
const optUppercase = document.getElementById('opt-uppercase');
const optLowercase = document.getElementById('opt-lowercase');
const optNumbers = document.getElementById('opt-numbers');
const optSymbols = document.getElementById('opt-symbols');
const optSimilar = document.getElementById('opt-similar');
const optRepeated = document.getElementById('opt-repeated');
const generateBtn = document.getElementById('generate-btn');
const regenerateBtn = document.getElementById('regenerate-btn');
const copyBtn = document.getElementById('copy-btn');
const toggleVisibilityBtn = document.getElementById('toggle-visibility-btn');
const themeToggleBtn = document.getElementById('theme-toggle');
const clearHistoryBtn = document.getElementById('clear-history-btn');
const historyContainer = document.getElementById('history-container');
const generatorWarning = document.getElementById('generator-warning');
const warningText = document.getElementById('warning-text');

// --- Helper Functions ---

/**
 * Escapes characters to prevent HTML/XSS injection.
 */
function escapeHtml(text) {
    return text
        .replace(/&/g, "&amp;")
        .replace(/</g, "&lt;")
        .replace(/>/g, "&gt;")
        .replace(/"/g, "&quot;")
        .replace(/'/g, "&#039;");
}

/**
 * Securely generates a random integer in the range [0, max - 1].
 * Uses rejection sampling to eliminate modulo bias.
 */
function secureRandomInt(max) {
    if (max <= 1) return 0;
    
    // We compute the largest multiple of 'max' that fits in a 32-bit unsigned integer.
    const limit = Math.floor(4294967296 / max) * max;
    const buffer = new Uint32Array(1);
    
    while (true) {
        window.crypto.getRandomValues(buffer);
        const val = buffer[0];
        if (val < limit) {
            return val % max;
        }
    }
}

/**
 * Custom Fisher-Yates shuffle utilizing our secure random number generator.
 */
function secureShuffleArray(array) {
    for (let i = array.length - 1; i > 0; i--) {
        const j = secureRandomInt(i + 1);
        const temp = array[i];
        array[i] = array[j];
        array[j] = temp;
    }
    return array;
}

// --- Password Generation Logic ---

/**
 * Compiles character pools and generates a secure password.
 */
function generatePassword(saveToHistory = false) {
    let length = parseInt(lengthSlider.value);
    
    // Read parameters state
    const useUppercase = optUppercase.checked;
    const useLowercase = optLowercase.checked;
    const useNumbers = optNumbers.checked;
    const useSymbols = optSymbols.checked;
    const excludeSimilar = optSimilar.checked;
    const avoidRepeated = optRepeated.checked;

    // Filter pools for similar characters if toggled
    let uppercasePool = CHAR_SETS.uppercase;
    let lowercasePool = CHAR_SETS.lowercase;
    let numbersPool = CHAR_SETS.numbers;
    let symbolsPool = CHAR_SETS.symbols;

    if (excludeSimilar) {
        uppercasePool = uppercasePool.replace(SIMILAR_CHARS_PATTERN, '');
        lowercasePool = lowercasePool.replace(SIMILAR_CHARS_PATTERN, '');
        numbersPool = numbersPool.replace(SIMILAR_CHARS_PATTERN, '');
        symbolsPool = symbolsPool.replace(SIMILAR_CHARS_PATTERN, '');
    }

    // Build the master pool and retain records of selected pools
    let pool = '';
    const activeSubPools = [];

    if (useUppercase) { pool += uppercasePool; activeSubPools.push(uppercasePool); }
    if (useLowercase) { pool += lowercasePool; activeSubPools.push(lowercasePool); }
    if (useNumbers) { pool += numbersPool; activeSubPools.push(numbersPool); }
    if (useSymbols) { pool += symbolsPool; activeSubPools.push(symbolsPool); }

    const poolSize = pool.length;

    // Validation: Require at least one character class
    if (poolSize === 0) {
        showEmptyPoolError();
        return;
    }

    // Repeated characters rule verification
    if (avoidRepeated && length > poolSize) {
        generatorWarning.classList.add('visible');
        warningText.textContent = `Pool has only ${poolSize} unique characters. Length capped.`;
        
        // Dynamic alignment
        length = poolSize;
        lengthSlider.value = poolSize;
        lengthNumber.value = poolSize;
    } else {
        generatorWarning.classList.remove('visible');
    }

    let password = '';

    if (avoidRepeated) {
        // Shuffle the pool and take the first L elements
        const poolArray = pool.split('');
        secureShuffleArray(poolArray);
        password = poolArray.slice(0, length).join('');
    } else {
        // Guarantee at least one character from each selected class to boost structural security
        const guaranteed = [];
        activeSubPools.forEach(subPool => {
            if (subPool.length > 0) {
                const idx = secureRandomInt(subPool.length);
                guaranteed.push(subPool[idx]);
            }
        });

        // Generate the rest using secure indexing
        const remainingLength = Math.max(0, length - guaranteed.length);
        const characters = [...guaranteed];
        
        for (let i = 0; i < remainingLength; i++) {
            const idx = secureRandomInt(poolSize);
            characters.push(pool[idx]);
        }

        // Shuffle the merged list to remove order patterns
        secureShuffleArray(characters);
        password = characters.join('');
    }

    currentPassword = password;
    
    // Display Password
    renderPassword(password);
    
    // Diagnostics update
    analyzePassword(password, poolSize, uppercasePool, lowercasePool, numbersPool, symbolsPool, avoidRepeated);
    
    if (saveToHistory) {
        addToHistory(password);
    }
}

/**
 * Renders the password string securely in the main output block.
 */
function renderPassword(password) {
    if (isPasswordHidden) {
        passwordDisplay.innerHTML = escapeHtml(password);
        passwordDisplay.classList.add('masked');
    } else {
        passwordDisplay.innerHTML = escapeHtml(password);
        passwordDisplay.classList.remove('masked');
    }
}

/**
 * Displays error states when no parameters are toggled.
 */
function showEmptyPoolError() {
    currentPassword = '';
    passwordDisplay.innerHTML = `<span class="password-placeholder" style="color: var(--strength-very-weak); font-weight: 600;">Enable at least 1 character class</span>`;
    
    // Clear dashboard components
    updateStrengthMeter(0);
    document.getElementById('stat-entropy').textContent = '0 bits';
    document.getElementById('stat-pool').textContent = '0';
    document.getElementById('crack-supercomputer').textContent = 'N/A';
    document.getElementById('crack-consumer').textContent = 'N/A';
    document.getElementById('crack-online').textContent = 'N/A';
    
    // Clear character bars
    ['uppercase', 'lowercase', 'numbers', 'symbols'].forEach(type => {
        document.getElementById(`bar-${type}`).style.width = '0%';
        document.getElementById(`cnt-${type}`).textContent = '0';
    });
}

// --- Metrics & Statistics Calculations ---

/**
 * Calculates mathematical entropy.
 * For no repetitions: Entropy = Log2( Pool! / (Pool - Length)! )
 */
function calculateEntropy(length, poolSize, avoidRepeated) {
    if (poolSize <= 0 || length <= 0) return 0;
    
    if (avoidRepeated) {
        if (length > poolSize) return 0;
        let sum = 0;
        for (let i = 0; i < length; i++) {
            sum += Math.log2(poolSize - i);
        }
        return sum;
    } else {
        return length * Math.log2(poolSize);
    }
}

/**
 * Formats time durations into clean user-facing representations.
 */
function formatCrackTime(seconds) {
    if (seconds === Infinity || isNaN(seconds)) return "Centuries";
    if (seconds < 0.001) return "Instantly";
    if (seconds < 1) return "< 1 second";
    
    const minutes = seconds / 60;
    if (minutes < 1) return `${Math.round(seconds)} seconds`;
    
    const hours = minutes / 60;
    if (hours < 1) return `${Math.round(minutes)} mins`;
    
    const days = hours / 24;
    if (days < 1) return `${Math.round(hours)} hours`;
    
    const months = days / 30.44;
    if (months < 1) return `${Math.round(days)} days`;
    
    const years = days / 365.25;
    if (years < 1) return `${Math.round(months)} months`;
    if (years < 100) return `${Math.round(years)} years`;
    
    const centuries = years / 100;
    if (centuries < 100) return `${Math.round(centuries)} centuries`;
    if (centuries < 10000) return `${Math.round(centuries)} centuries`;
    
    const millionYears = years / 1000000;
    if (millionYears < 1000) return `${Math.round(millionYears)} million yrs`;
    
    const billionYears = years / 1000000000;
    return `${Math.round(billionYears)} billion yrs`;
}

/**
 * Updates diagnostic meters, metrics cards, crack speeds, and proportions bar graph.
 */
function analyzePassword(password, poolSize, upPool, lowPool, numPool, symPool, avoidRepeated) {
    const length = password.length;
    
    // 1. Entropy
    const entropy = calculateEntropy(length, poolSize, avoidRepeated);
    document.getElementById('stat-entropy').textContent = `${Math.round(entropy)} bits`;
    document.getElementById('stat-pool').textContent = poolSize;

    // 2. Strength Gauge
    updateStrengthMeter(entropy);

    // 3. Crack Time calculations
    // Combinations search space S
    let searchSpace = 0;
    if (avoidRepeated) {
        let comb = 1;
        for (let i = 0; i < length; i++) {
            comb *= (poolSize - i);
        }
        searchSpace = comb;
    } else {
        searchSpace = Math.pow(poolSize, length);
    }
    
    // Average guesses needed = Search Space / 2
    const averageGuesses = searchSpace / 2;

    // Speeds:
    // Online attack: 1,000 guesses per second (10^3)
    // Consumer PC: 10,000,000,000 guesses per second (10^10)
    // Supercomputer: 10,000,000,000,000,000 guesses per second (10^16)
    const timeOnline = averageGuesses / 1000;
    const timeConsumer = averageGuesses / 10000000000;
    const timeSuper = averageGuesses / 10000000000000000;

    document.getElementById('crack-online').textContent = formatCrackTime(timeOnline);
    document.getElementById('crack-consumer').textContent = formatCrackTime(timeConsumer);
    document.getElementById('crack-supercomputer').textContent = formatCrackTime(timeSuper);

    // 4. Character proportions calculation
    let upCnt = 0, lowCnt = 0, numCnt = 0, symCnt = 0;
    
    for (let i = 0; i < length; i++) {
        const char = password[i];
        if (upPool.includes(char)) upCnt++;
        else if (lowPool.includes(char)) lowCnt++;
        else if (numPool.includes(char)) numCnt++;
        else if (symPool.includes(char)) symCnt++;
    }

    const pctUp = length > 0 ? (upCnt / length) * 100 : 0;
    const pctLow = length > 0 ? (lowCnt / length) * 100 : 0;
    const pctNum = length > 0 ? (numCnt / length) * 100 : 0;
    const pctSym = length > 0 ? (symCnt / length) * 100 : 0;

    document.getElementById('bar-uppercase').style.width = `${pctUp}%`;
    document.getElementById('cnt-uppercase').textContent = upCnt;

    document.getElementById('bar-lowercase').style.width = `${pctLow}%`;
    document.getElementById('cnt-lowercase').textContent = lowCnt;

    document.getElementById('bar-numbers').style.width = `${pctNum}%`;
    document.getElementById('cnt-numbers').textContent = numCnt;

    document.getElementById('bar-symbols').style.width = `${pctSym}%`;
    document.getElementById('cnt-symbols').textContent = symCnt;
}

/**
 * Assigns visual strengths, colors, glows, and labels dynamically.
 */
function updateStrengthMeter(entropy) {
    const fill = document.getElementById('strength-fill');
    const label = document.getElementById('strength-label');
    
    let width = 0;
    let labelText = '';
    let color = '';
    
    if (entropy === 0) {
        width = 0;
        labelText = 'N/A';
        color = 'var(--text-muted)';
    } else if (entropy < 28) {
        width = 20;
        labelText = 'Very Weak';
        color = 'var(--strength-very-weak)';
    } else if (entropy < 50) {
        width = 40;
        labelText = 'Weak';
        color = 'var(--strength-weak)';
    } else if (entropy < 75) {
        width = 60;
        labelText = 'Medium';
        color = 'var(--strength-medium)';
    } else if (entropy < 100) {
        width = 80;
        labelText = 'Strong';
        color = 'var(--strength-strong)';
    } else {
        width = 100;
        labelText = 'Very Strong';
        color = 'var(--strength-very-strong)';
    }
    
    fill.style.width = `${width}%`;
    fill.style.backgroundColor = color;
    fill.style.boxShadow = entropy > 0 ? `0 0 10px ${color}, 0 0 5px ${color}` : 'none';
    label.textContent = labelText;
    label.style.color = color;
}

// --- History Tracker ---

/**
 * Adds password to session storage array, ensuring limit of 10.
 */
function addToHistory(password) {
    if (!password) return;
    
    // Avoid double entries
    if (passwordHistory.length > 0 && passwordHistory[0] === password) return;

    passwordHistory.unshift(password);
    if (passwordHistory.length > 10) {
        passwordHistory.pop();
    }
    renderHistory();
}

/**
 * Builds history elements into the side container panel.
 */
function renderHistory() {
    if (passwordHistory.length === 0) {
        historyContainer.innerHTML = '<div class="history-empty">No passwords generated yet</div>';
        return;
    }

    historyContainer.innerHTML = '';
    passwordHistory.forEach((pass) => {
        const item = document.createElement('div');
        item.className = 'history-item';
        item.innerHTML = `
            <span class="history-pass-text">${escapeHtml(pass)}</span>
            <span class="history-copy-hint">Copy</span>
        `;
        
        item.addEventListener('click', () => {
            copyText(pass, item);
        });

        historyContainer.appendChild(item);
    });
}

// --- Clipboard Interactions ---

/**
 * Copy to Clipboard using Web API with tooltip styling feedback.
 */
function copyText(text, targetElement) {
    if (!text) return;
    
    navigator.clipboard.writeText(text).then(() => {
        if (targetElement === copyBtn) {
            // Main clipboard feedback
            copyBtn.classList.add('copied');
            setTimeout(() => {
                copyBtn.classList.remove('copied');
            }, 2000);
        } else {
            // History list feedback
            const hint = targetElement.querySelector('.history-copy-hint');
            if (hint) {
                hint.textContent = 'Copied!';
                hint.style.color = 'var(--strength-strong)';
                setTimeout(() => {
                    hint.textContent = 'Copy';
                    hint.style.color = '';
                }, 1500);
            }
        }
    }).catch(err => {
        console.error('Clipboard copy failed:', err);
    });
}

// --- Initialization & Setup ---

function init() {
    // 1. Theme Configuration
    const savedTheme = localStorage.getItem('theme') || 'dark';
    if (savedTheme === 'light') {
        document.body.setAttribute('data-theme', 'light');
    }

    // 2. Length Slider Sync and limits
    lengthSlider.addEventListener('input', (e) => {
        lengthNumber.value = e.target.value;
        generatePassword(false); // real-time preview without flooding history
    });

    lengthNumber.addEventListener('input', (e) => {
        let val = parseInt(e.target.value);
        if (isNaN(val)) return;
        
        // Enforce boundary parameters
        if (val < 4) val = 4;
        if (val > 64) val = 64;
        
        lengthSlider.value = val;
        e.target.value = val;
        generatePassword(false);
    });

    // 3. Bind checkbox toggles
    [optUppercase, optLowercase, optNumbers, optSymbols, optSimilar, optRepeated].forEach(el => {
        el.addEventListener('change', () => {
            // Reset sliders if Avoid Repeated changes or pool shifts
            if (!optRepeated.checked) {
                lengthSlider.setAttribute('max', '64');
                lengthNumber.setAttribute('max', '64');
            }
            generatePassword(false);
        });
    });

    // 4. Action buttons
    generateBtn.addEventListener('click', () => generatePassword(true));
    regenerateBtn.addEventListener('click', () => {
        // Trigger a nice spin micro-animation on regenerate
        const svg = regenerateBtn.querySelector('svg');
        svg.style.transition = 'transform 0.4s ease';
        svg.style.transform = 'rotate(180deg)';
        
        generatePassword(true);
        
        setTimeout(() => {
            svg.style.transition = 'none';
            svg.style.transform = 'rotate(0deg)';
        }, 400);
    });
    
    copyBtn.addEventListener('click', () => {
        copyText(currentPassword, copyBtn);
        // also add to history if copied (if it's not already there)
        addToHistory(currentPassword);
    });

    // 5. Visibility masks
    toggleVisibilityBtn.addEventListener('click', () => {
        isPasswordHidden = !isPasswordHidden;
        const svg = toggleVisibilityBtn.querySelector('svg');
        
        if (isPasswordHidden) {
            passwordDisplay.classList.add('masked');
            svg.innerHTML = EYE_CLOSED_PATH;
            svg.style.opacity = '0.7';
        } else {
            passwordDisplay.classList.remove('masked');
            svg.innerHTML = EYE_OPEN_PATH;
            svg.style.opacity = '1';
        }
    });

    // 6. Clear history
    clearHistoryBtn.addEventListener('click', () => {
        passwordHistory = [];
        renderHistory();
    });

    // 7. Theme toggle button handler
    themeToggleBtn.addEventListener('click', () => {
        const activeTheme = document.body.getAttribute('data-theme');
        if (activeTheme === 'light') {
            document.body.removeAttribute('data-theme');
            localStorage.setItem('theme', 'dark');
        } else {
            document.body.setAttribute('data-theme', 'light');
            localStorage.setItem('theme', 'light');
        }
    });

    // 8. Generate starting password
    generatePassword(false);
}

// Fire initial setup
document.addEventListener('DOMContentLoaded', init);

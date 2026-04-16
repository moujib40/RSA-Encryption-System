#include <iostream>
#include <vector>
#include <fstream>
#include <sstream>
#include <string>
#include <cmath>
#include <limits>

using namespace std;

// ---------- Math helpers ----------

long long gcd_ll(long long a, long long b) {
    while (b != 0) {
        long long t = b;
        b = a % b;
        a = t;
    }
    return a;
}

// Extended Euclidean Algorithm: ax + by = gcd(a,b)
long long extended_gcd(long long a, long long b, long long &x, long long &y) {
    if (b == 0) {
        x = 1;
        y = 0;
        return a;
    }
    long long x1, y1;
    long long g = extended_gcd(b, a % b, x1, y1);
    x = y1;
    y = x1 - (a / b) * y1;
    return g;
}

// Modular inverse of a mod m (a * inv ≡ 1 (mod m))
long long mod_inverse(long long a, long long m) {
    long long x, y;
    long long g = extended_gcd(a, m, x, y);
    if (g != 1) {
        return -1; // inverse does not exist
    }
    x %= m;
    if (x < 0) x += m;
    return x;
}

// Fast modular exponentiation: base^exp mod mod
// Assumes n is small enough that base*base fits in long long
long long mod_pow(long long base, long long exp, long long mod) {
    long long result = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1) result = (result * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return result;
}

// Very simple primality test (enough for small homework primes)
bool is_prime(long long n) {
    if (n < 2) return false;
    if (n % 2 == 0) return n == 2;
    for (long long i = 3; i * i <= n; i += 2) {
        if (n % i == 0) return false;
    }
    return true;
}

// Factor n by trial division (for the "attack" step)
bool factor_n(long long n, long long &p, long long &q) {
    for (long long i = 2; i * i <= n; ++i) {
        if (n % i == 0) {
            p = i;
            q = n / i;
            return true;
        }
    }
    return false;
}

// ---------- RSA helpers ----------

struct RSAKeys {
    long long n;
    long long e;
    long long d;
    long long p;
    long long q;
    long long phi;
};

bool generate_keys(long long p, long long q, RSAKeys &keys) {
    if (!is_prime(p) || !is_prime(q)) {
        cout << "Error: p and q must be prime.\n";
        return false;
    }
    if (p == q) {
        cout << "Error: p and q must be different.\n";
        return false;
    }

    long long n = p * q;
    long long phi = (p - 1) * (q - 1);

    // Choose a small e that is coprime with phi
    long long e = 3;
    while (e < phi && gcd_ll(e, phi) != 1) {
        e += 2; // try odd numbers
    }
    if (e >= phi) {
        cout << "Error: could not find suitable e.\n";
        return false;
    }

    long long d = mod_inverse(e, phi);
    if (d == -1) {
        cout << "Error: could not compute modular inverse.\n";
        return false;
    }

    keys.n = n;
    keys.e = e;
    keys.d = d;
    keys.p = p;
    keys.q = q;
    keys.phi = phi;

    return true;
}

// Encrypt text to vector of ciphertext integers
vector<long long> rsa_encrypt(const string &text, long long n, long long e) {
    vector<long long> cipher;
    for (unsigned char ch : text) {
        long long m = static_cast<long long>(ch);
        long long c = mod_pow(m, e, n);
        cipher.push_back(c);
    }
    return cipher;
}

// Decrypt vector of ciphertext integers to text
string rsa_decrypt(const vector<long long> &cipher, long long n, long long d) {
    string result;
    for (long long c : cipher) {
        long long m = mod_pow(c, d, n);
        char ch = static_cast<char>(m);
        result.push_back(ch);
    }
    return result;
}

// Save encrypted text and public key (n, e) to file
bool save_to_file(const string &filename, const vector<long long> &cipher, long long n, long long e) {
    ofstream out(filename);
    if (!out) return false;

    out << n << " " << e << "\n";
    for (size_t i = 0; i < cipher.size(); ++i) {
        out << cipher[i];
        if (i + 1 < cipher.size()) out << " ";
    }
    out << "\n";
    return true;
}

// Read encrypted text and public key (n, e) from file
bool read_from_file(const string &filename, long long &n, long long &e, vector<long long> &cipher) {
    ifstream in(filename);
    if (!in) return false;

    cipher.clear();
    in >> n >> e;
    long long c;
    while (in >> c) {
        cipher.push_back(c);
    }
    return true;
}

// Recover private key from n and e (factor n, compute phi, then d)
bool recover_private_key(long long n, long long e, long long &d, long long &p, long long &q, long long &phi) {
    if (!factor_n(n, p, q)) {
        cout << "Error: could not factor n.\n";
        return false;
    }
    phi = (p - 1) * (q - 1);
    d = mod_inverse(e, phi);
    if (d == -1) {
        cout << "Error: could not compute modular inverse.\n";
        return false;
    }
    return true;
}

// ---------- Simple console UI ----------

void clear_input() {
    cin.clear();
    cin.ignore(numeric_limits<streamsize>::max(), '\n');
}

int main() {
    RSAKeys keys{};
    bool keys_generated = false;

    while (true) {
        cout << "\n=== RSA System (Level B, C++) ===\n";
        cout << "1. Generate keys (input p, q, text, encrypt & save)\n";
        cout << "2. Read encrypted file, recover private key from n, decrypt\n";
        cout << "3. Exit\n";
        cout << "Choose option: ";

        int choice;
        if (!(cin >> choice)) {
            clear_input();
            continue;
        }
        clear_input();

        if (choice == 1) {
            long long p, q;
            cout << "Enter prime p (small, e.g. 101): ";
            cin >> p;
            cout << "Enter prime q (small, e.g. 113): ";
            cin >> q;
            clear_input();

            if (!generate_keys(p, q, keys)) {
                continue;
            }
            keys_generated = true;

            cout << "Public key (n, e): (" << keys.n << ", " << keys.e << ")\n";
            cout << "Private key d: " << keys.d << "\n";
            cout << "phi: " << keys.phi << "\n";

            cout << "Enter text to encrypt: ";
            string text;
            getline(cin, text);

            vector<long long> cipher = rsa_encrypt(text, keys.n, keys.e);

            cout << "Encrypted numbers:\n";
            for (auto c : cipher) cout << c << " ";
            cout << "\n";

            string filename;
            cout << "Enter filename to save (e.g., cipher.txt): ";
            getline(cin, filename);

            if (save_to_file(filename, cipher, keys.n, keys.e)) {
                cout << "Saved to file: " << filename << "\n";
            } else {
                cout << "Error: could not save file.\n";
            }

        } else if (choice == 2) {
            string filename;
            cout << "Enter filename to read (e.g., cipher.txt): ";
            getline(cin, filename);

            long long n, e;
            vector<long long> cipher;
            if (!read_from_file(filename, n, e, cipher)) {
                cout << "Error: could not read file.\n";
                continue;
            }

            cout << "Read public key from file: n = " << n << ", e = " << e << "\n";
            cout << "Ciphertext numbers:\n";
            for (auto c : cipher) cout << c << " ";
            cout << "\n";

            long long d, p, q, phi;
            if (!recover_private_key(n, e, d, p, q, phi)) {
                continue;
            }

            cout << "Recovered factors: p = " << p << ", q = " << q << "\n";
            cout << "phi = " << phi << "\n";
            cout << "Recovered private key d = " << d << "\n";

            string decrypted = rsa_decrypt(cipher, n, d);
            cout << "Decrypted text: " << decrypted << "\n";

        } else if (choice == 3) {
            break;
        } else {
            cout << "Invalid choice.\n";
        }
    }

    return 0;
}

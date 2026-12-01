//! Go's `fmt.Sprintf` over projected data, for the template `printf` function: verbs `v d s q f
//! F e E g G x X t c b o %`, flags `+ - # 0 space`, width and precision (`*` included), and
//! Go's error forms (`%!d(string=x)`, `%!d(MISSING)`, `%!(EXTRA int=1)`, `%!(NOVERB)`).

use super::data::Data;
use super::gofmt::{format_g, quote};

#[derive(Clone, Copy, Default)]
struct Spec {
    plus: bool,
    minus: bool,
    sharp: bool,
    zero: bool,
    space: bool,
    width: Option<usize>,
    prec: Option<usize>,
}

/// `None` when an argument is a raw struct, which this port cannot print.
pub(crate) fn sprintf(format: &str, args: &[Data]) -> Option<String> {
    let mut out = String::new();
    let mut argn = 0;
    let chars: Vec<char> = format.chars().collect();
    let mut i = 0;
    while i < chars.len() {
        if chars[i] != '%' {
            out.push(chars[i]);
            i += 1;
            continue;
        }
        i += 1;
        let mut spec = Spec::default();
        while i < chars.len() {
            match chars[i] {
                '+' => spec.plus = true,
                '-' => spec.minus = true,
                '#' => spec.sharp = true,
                '0' => spec.zero = true,
                ' ' => spec.space = true,
                _ => break,
            }
            i += 1;
        }
        let (width, ni) = number_or_star(&chars, i, args, &mut argn);
        spec.width = width;
        i = ni;
        if i < chars.len() && chars[i] == '.' {
            i += 1;
            let (prec, ni) = number_or_star(&chars, i, args, &mut argn);
            spec.prec = Some(prec.unwrap_or(0));
            i = ni;
        }
        let Some(&verb) = chars.get(i) else {
            out.push_str("%!(NOVERB)");
            break;
        };
        i += 1;
        if verb == '%' {
            out.push('%');
            continue;
        }
        let Some(arg) = args.get(argn) else {
            out.push_str(&format!("%!{verb}(MISSING)"));
            continue;
        };
        argn += 1;
        out.push_str(&format_arg(arg, verb, spec)?);
    }
    if argn < args.len() {
        let extra: Option<Vec<String>> = args[argn..]
            .iter()
            .map(|a| if matches!(a, Data::Null) { Some("<nil>".to_string()) } else { a.go_v().map(|v| format!("{}={v}", a.go_type())) })
            .collect();
        out.push_str(&format!("%!(EXTRA {})", extra?.join(", ")));
    }
    Some(out)
}

fn number_or_star(chars: &[char], mut i: usize, args: &[Data], argn: &mut usize) -> (Option<usize>, usize) {
    if chars.get(i) == Some(&'*') {
        let n = match args.get(*argn) {
            Some(Data::Int(n) | Data::Int64(n)) => usize::try_from(*n).ok(),
            Some(Data::Uint(n)) => usize::try_from(*n).ok(),
            _ => None,
        };
        *argn += 1;
        return (n, i + 1);
    }
    let start = i;
    while i < chars.len() && chars[i].is_ascii_digit() {
        i += 1;
    }
    if i == start {
        return (None, i);
    }
    (chars[start..i].iter().collect::<String>().parse().ok(), i)
}

fn bad_verb(arg: &Data, verb: char) -> Option<String> {
    if matches!(arg, Data::Null) {
        return Some(format!("%!{verb}(<nil>)"));
    }
    Some(format!("%!{verb}({}={})", arg.go_type(), arg.go_v()?))
}

fn format_arg(arg: &Data, verb: char, spec: Spec) -> Option<String> {
    match arg {
        Data::Opaque(_) => None,
        Data::Null => match verb {
            'v' => Some(pad("<nil>".into(), spec, false)),
            _ => bad_verb(arg, verb),
        },
        Data::Bool(b) => match verb {
            'v' | 't' => Some(pad(b.to_string(), spec, false)),
            _ => bad_verb(arg, verb),
        },
        Data::Int(n) | Data::Int64(n) => format_int(i128::from(*n), verb, spec).map_or_else(|| bad_verb(arg, verb), Some),
        Data::Uint(n) => format_int(i128::from(*n), verb, spec).map_or_else(|| bad_verb(arg, verb), Some),
        Data::Double(f) => format_float(*f, verb, spec).map_or_else(|| bad_verb(arg, verb), Some),
        Data::String(s) => match verb {
            'v' | 's' => Some(pad(truncate(s, spec.prec), spec, false)),
            'q' => Some(pad(quote(s), spec, false)),
            'x' | 'X' => {
                let hex: String = s.bytes().map(|b| if verb == 'x' { format!("{b:02x}") } else { format!("{b:02X}") }).collect();
                Some(pad(hex, spec, false))
            }
            _ => bad_verb(arg, verb),
        },
        Data::List(items, _) => {
            let parts: Option<Vec<String>> = items.iter().map(|i| format_arg(i, verb, Spec { width: spec.width, ..spec })).collect();
            Some(format!("[{}]", parts?.join(" ")))
        }
        Data::Map(m, _) => {
            let parts: Option<Vec<String>> =
                m.iter().map(|(k, v)| Some(format!("{}:{}", format_arg(&Data::str(k), verb, spec)?, format_arg(v, verb, spec)?))).collect();
            Some(format!("map[{}]", parts?.join(" ")))
        }
    }
}

fn truncate(s: &str, prec: Option<usize>) -> String {
    match prec {
        Some(p) => s.chars().take(p).collect(),
        None => s.to_string(),
    }
}

/// Pads to the width: left with spaces (or zeros for numbers with `0` and no `-`), right with
/// `-`.
fn pad(s: String, spec: Spec, numeric: bool) -> String {
    let Some(width) = spec.width else { return s };
    let len = s.chars().count();
    if len >= width {
        return s;
    }
    let fill = width - len;
    if spec.minus {
        return s + &" ".repeat(fill);
    }
    if spec.zero && numeric {
        let (sign, digits) = match s.chars().next() {
            Some(c @ ('-' | '+' | ' ')) => (c.to_string(), s[1..].to_string()),
            _ => (String::new(), s),
        };
        return format!("{sign}{}{digits}", "0".repeat(fill));
    }
    " ".repeat(fill) + &s
}

fn sign(neg: bool, spec: Spec) -> &'static str {
    if neg {
        "-"
    } else if spec.plus {
        "+"
    } else if spec.space {
        " "
    } else {
        ""
    }
}

fn format_int(n: i128, verb: char, spec: Spec) -> Option<String> {
    let neg = n < 0;
    let abs = n.unsigned_abs();
    let (mut digits, prefix) = match verb {
        'v' | 'd' => (abs.to_string(), ""),
        'b' => (format!("{abs:b}"), if spec.sharp { "0b" } else { "" }),
        'o' => (format!("{abs:o}"), if spec.sharp { "0" } else { "" }),
        'x' => (format!("{abs:x}"), if spec.sharp { "0x" } else { "" }),
        'X' => (format!("{abs:X}"), if spec.sharp { "0X" } else { "" }),
        'c' => {
            let c = u32::try_from(n).ok().and_then(char::from_u32).unwrap_or('\u{fffd}');
            return Some(pad(c.to_string(), spec, false));
        }
        'q' => {
            let c = u32::try_from(n).ok().and_then(char::from_u32).unwrap_or('\u{fffd}');
            let q = quote(&c.to_string());
            return Some(pad(format!("'{}'", q[1..q.len() - 1].replace("\\\"", "\"").replace('\'', "\\'")), spec, false));
        }
        _ => return None,
    };
    if let Some(p) = spec.prec {
        if p == 0 && abs == 0 {
            digits = String::new();
        } else if digits.len() < p {
            digits = "0".repeat(p - digits.len()) + &digits;
        }
    }
    let body = format!("{}{prefix}{digits}", sign(neg, spec));
    // Go ignores the 0 flag when a precision is given.
    Some(pad(body, Spec { zero: spec.zero && spec.prec.is_none(), ..spec }, true))
}

/// The digits and decimal exponent of `f` rounded to `sig` significant digits (`None`: the
/// shortest that round-trips), trailing zeros dropped.
fn decimal(f: f64, sig: Option<usize>) -> (String, i32) {
    let e = match sig {
        Some(s) => format!("{:.*e}", s.saturating_sub(1), f.abs()),
        None => format!("{:e}", f.abs()),
    };
    let (mant, exp) = e.split_once('e').unwrap_or((&e, "0"));
    let mut digits: String = mant.chars().filter(char::is_ascii_digit).collect();
    while digits.len() > 1 && digits.ends_with('0') {
        digits.pop();
    }
    (digits, exp.parse().unwrap_or(0))
}

fn exp_form(digits: &str, exp: i32, frac_digits: usize, upper: bool) -> String {
    let (first, rest) = digits.split_at(1.min(digits.len()));
    let mut frac: String = rest.to_string();
    while frac.len() < frac_digits {
        frac.push('0');
    }
    frac.truncate(frac_digits);
    let e = if upper { 'E' } else { 'e' };
    let esign = if exp < 0 { '-' } else { '+' };
    let body = if frac.is_empty() { first.to_string() } else { format!("{first}.{frac}") };
    format!("{body}{e}{esign}{:02}", exp.unsigned_abs())
}

fn fixed_form(digits: &str, exp: i32, frac_digits: Option<usize>) -> String {
    let dp = exp + 1;
    let (int, frac) = if dp <= 0 {
        ("0".to_string(), format!("{}{digits}", "0".repeat(dp.unsigned_abs() as usize)))
    } else if dp as usize >= digits.len() {
        (format!("{digits}{}", "0".repeat(dp as usize - digits.len())), String::new())
    } else {
        (digits[..dp as usize].to_string(), digits[dp as usize..].to_string())
    };
    let frac = match frac_digits {
        Some(n) => {
            let mut f = frac;
            while f.len() < n {
                f.push('0');
            }
            f.truncate(n);
            f
        }
        None => frac,
    };
    if frac.is_empty() { int } else { format!("{int}.{frac}") }
}

fn format_float(f: f64, verb: char, spec: Spec) -> Option<String> {
    let neg = f.is_sign_negative() && !f.is_nan();
    if f.is_nan() || f.is_infinite() {
        if !matches!(verb, 'v' | 'g' | 'G' | 'e' | 'E' | 'f' | 'F' | 'x' | 'X' | 'b') {
            return None;
        }
        let body = if f.is_nan() {
            format!(
                "{}NaN",
                if spec.plus {
                    "+"
                } else if spec.space {
                    " "
                } else {
                    ""
                }
            )
        } else {
            format!(
                "{}Inf",
                if neg {
                    "-"
                } else if spec.space && !spec.plus {
                    " "
                } else {
                    "+"
                }
            )
        };
        return Some(pad(body, Spec { zero: false, ..spec }, true));
    }
    let body = match verb {
        'v' if spec.prec.is_none() => {
            let g = format_g(f.abs());
            format!("{}{g}", sign(neg, spec))
        }
        'v' | 'g' | 'G' => {
            let upper = verb == 'G';
            let (digits, exp) = decimal(f, spec.prec.map(|p| p.max(1)));
            let eprec = match spec.prec {
                None => 6,
                Some(p) => {
                    let p = p.max(1) as i32;
                    if p > digits.len() as i32 && digits.len() as i32 > exp { digits.len() as i32 } else { p }
                }
            };
            let s = if exp < -4 || exp >= eprec {
                exp_form(&digits, exp, digits.len().saturating_sub(1), upper)
            } else {
                fixed_form(&digits, exp, None)
            };
            format!("{}{s}", sign(neg, spec))
        }
        'e' | 'E' => {
            let p = spec.prec.unwrap_or(6);
            let (digits, exp) = decimal(f, Some(p + 1));
            format!("{}{}", sign(neg, spec), exp_form(&digits, exp, p, verb == 'E'))
        }
        'f' | 'F' => {
            let p = spec.prec.unwrap_or(6);
            format!("{}{:.p$}", sign(neg, spec), f.abs())
        }
        _ => return None,
    };
    Some(pad(body, spec, true))
}

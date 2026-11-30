// @ensures past ES_IFD (64) nested ifs: the innermost if (66 deep) has no
// frame of the clause symbols, so its else path drops what the then block
// learned of g (g == 7 at a fresh version is not kept) rather than keep
// it: "return 1;" on the else path does not prove g == 7.
// Expected: tl0c: error 130 line 79: @ensures(g == 7) not proven at this return
var g: u64;

@ensures(g == 7)
fn f(c: u64) -> u64 {
    if c > 0 {
        if c > 1 {
            if c > 2 {
                if c > 3 {
                    if c > 4 {
                        if c > 5 {
                            if c > 6 {
                                if c > 7 {
                                    if c > 8 {
                                        if c > 9 {
                                            if c > 10 {
                                                if c > 11 {
                                                    if c > 12 {
                                                        if c > 13 {
                                                            if c > 14 {
                                                                if c > 15 {
                                                                    if c > 16 {
                                                                        if c > 17 {
                                                                            if c > 18 {
                                                                                if c > 19 {
                                                                                    if c > 20 {
                                                                                        if c > 21 {
                                                                                            if c > 22 {
                                                                                                if c > 23 {
                                                                                                    if c > 24 {
                                                                                                        if c > 25 {
                                                                                                            if c > 26 {
                                                                                                                if c > 27 {
                                                                                                                    if c > 28 {
                                                                                                                        if c > 29 {
                                                                                                                            if c > 30 {
                                                                                                                                if c > 31 {
                                                                                                                                    if c > 32 {
                                                                                                                                        if c > 33 {
                                                                                                                                            if c > 34 {
                                                                                                                                                if c > 35 {
                                                                                                                                                    if c > 36 {
                                                                                                                                                        if c > 37 {
                                                                                                                                                            if c > 38 {
                                                                                                                                                                if c > 39 {
                                                                                                                                                                    if c > 40 {
                                                                                                                                                                        if c > 41 {
                                                                                                                                                                            if c > 42 {
                                                                                                                                                                                if c > 43 {
                                                                                                                                                                                    if c > 44 {
                                                                                                                                                                                        if c > 45 {
                                                                                                                                                                                            if c > 46 {
                                                                                                                                                                                                if c > 47 {
                                                                                                                                                                                                    if c > 48 {
                                                                                                                                                                                                        if c > 49 {
                                                                                                                                                                                                            if c > 50 {
                                                                                                                                                                                                                if c > 51 {
                                                                                                                                                                                                                    if c > 52 {
                                                                                                                                                                                                                        if c > 53 {
                                                                                                                                                                                                                            if c > 54 {
                                                                                                                                                                                                                                if c > 55 {
                                                                                                                                                                                                                                    if c > 56 {
                                                                                                                                                                                                                                        if c > 57 {
                                                                                                                                                                                                                                            if c > 58 {
                                                                                                                                                                                                                                                if c > 59 {
                                                                                                                                                                                                                                                    if c > 60 {
                                                                                                                                                                                                                                                        if c > 61 {
                                                                                                                                                                                                                                                            if c > 62 {
                                                                                                                                                                                                                                                                if c > 63 {
                                                                                                                                                                                                                                                                    if c > 64 {
                                                                                                                                                                                                                                                                        if c == 500 {
                                                                                                                                                                                                                                                                            g = 7;
                                                                                                                                                                                                                                                                            return 0;
                                                                                                                                                                                                                                                                        } else {
                                                                                                                                                                                                                                                                            return 1;
                                                                                                                                                                                                                                                                        }
                                                                                                                                                                                                                                                                    }
                                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                                            }
                                                                                                                                                                                                                                                        }
                                                                                                                                                                                                                                                    }
                                                                                                                                                                                                                                                }
                                                                                                                                                                                                                                            }
                                                                                                                                                                                                                                        }
                                                                                                                                                                                                                                    }
                                                                                                                                                                                                                                }
                                                                                                                                                                                                                            }
                                                                                                                                                                                                                        }
                                                                                                                                                                                                                    }
                                                                                                                                                                                                                }
                                                                                                                                                                                                            }
                                                                                                                                                                                                        }
                                                                                                                                                                                                    }
                                                                                                                                                                                                }
                                                                                                                                                                                            }
                                                                                                                                                                                        }
                                                                                                                                                                                    }
                                                                                                                                                                                }
                                                                                                                                                                            }
                                                                                                                                                                        }
                                                                                                                                                                    }
                                                                                                                                                                }
                                                                                                                                                            }
                                                                                                                                                        }
                                                                                                                                                    }
                                                                                                                                                }
                                                                                                                                            }
                                                                                                                                        }
                                                                                                                                    }
                                                                                                                                }
                                                                                                                            }
                                                                                                                        }
                                                                                                                    }
                                                                                                                }
                                                                                                            }
                                                                                                        }
                                                                                                    }
                                                                                                }
                                                                                            }
                                                                                        }
                                                                                    }
                                                                                }
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                            }
                                                        }
                                                    }
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    g = 7;
    return 2;
}

fn main() -> u64 {
    f(syscall6(39, 0, 0, 0, 0, 0, 0));
    return 0;
}

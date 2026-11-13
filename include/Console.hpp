#pragma once

#include <cstddef>
#include <string>
#include <utility>
#include <vector>

#include "BigInt.hpp"

std::size_t utf8_width( const std::string& s ) noexcept;
std::string make_bullets( std::size_t n );
std::string make_border( std::size_t W );
std::string str_ljust( const std::string& s, std::size_t w );
std::pair<std::string, std::size_t> make_section_title( const std::string& title, std::size_t min_w = 0u );

void print_block( const std::string& title, const std::vector<std::string>& lines );
std::string field( const std::string& name, const std::string& value, std::size_t width = 7u );
std::string verdict( bool ok );

std::string hex_bytes( const BigInt& x );

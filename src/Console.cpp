#include <algorithm>
#include <print>

#include "Console.hpp"

std::size_t utf8_width( const std::string& s ) noexcept {

    std::size_t n = 0u;

    for ( unsigned char c : s ) {

        if ( ( c & 0xC0u ) != 0x80u ) ++n;
    }

    return n;
}

std::string make_bullets( std::size_t n ) {

    std::string r;
    r.reserve( 4u * n );

    for ( std::size_t i = 0u; i < n; ++i ) {

        if ( i ) r += ' ';
        r += "•";
    }

    return r;
}

std::string make_border( std::size_t W ) {

    return make_bullets( ( W + 1u ) / 2u );
}

std::string str_ljust( const std::string& s, std::size_t w ) {

    const std::size_t v = utf8_width( s );
    return v < w ? s + std::string( w - v, ' ' ) : s;
}

std::pair<std::string, std::size_t> make_section_title( const std::string& title, std::size_t min_w ) {

    const std::size_t tv = utf8_width( title );
    const std::size_t min_bullets = 3u;
    const std::size_t L = std::max( min_bullets, min_w > tv ? ( min_w - tv + 4u ) / 4u : min_bullets );
    std::size_t W = 4u * L + tv;
    const std::string extra = ( W % 2u == 0u ) ? " " : "";

    if ( W % 2u == 0u ) ++W;

    return { make_bullets( L ) + ' ' + extra + title + ' ' + make_bullets( L ), W };
}

void print_block( const std::string& title, const std::vector<std::string>& lines ) {

    std::size_t cw = 0u;
    for ( const auto& l : lines )
        cw = std::max( cw, utf8_width( l ) );

    auto [title_line, W] = make_section_title( title, cw );

    std::println( "{}", title_line );
    for ( const auto& l : lines )
        std::println( "{}", l );
    std::println( "{}", make_border( W ) );
}

std::string field( const std::string& name, const std::string& value, std::size_t width ) {

    return "  " + str_ljust( name, width ) + "= " + value;
}

std::string verdict( bool ok ) {

    return ok ? "(вірно)" : "(помилка)";
}

std::string hex_bytes( const BigInt& x ) {

    std::string h = x.ToHex();
    if ( h.size() % 2u != 0u ) h.insert( h.begin(), '0' );

    return h;
}

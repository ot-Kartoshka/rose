#include "Errors.hpp"

std::string_view error_to_string( Error err ) {
    switch ( err ) {
    case Error::InvalidInput:
        return "порожній ввід або відсутній аргумент";
    case Error::ParseError:
        return "очікується dec, 0xHEX або 0bBIN";
    case Error::NotANumber:
        return "некоректний символ у числі";
    case Error::InvalidBitLength:
        return "некоректна бітова довжина";
    case Error::InvalidInterval:
        return "некоректний інтервал";
    case Error::PrimeNotFound:
        return "просте число не знайдено";
    case Error::NoInverse:
        return "оберненого за модулем не існує";
    case Error::InvalidPrimes:
        return "p і q мають бути різними непарними простими";
    case Error::OutOfRange:
        return "число поза межами [0, n-1]";
    case Error::ModulusTooSmall:
        return "не виконано n1 >= n";
    case Error::SignatureInvalid:
        return "підпис невірний";
    case Error::InvalidKey:
        return "некоректний ключ";
    case Error::FileReadError:
        return "помилка читання файлу";
    case Error::FileWriteError:
        return "помилка запису файлу";
    case Error::MalformedMessage:
        return "битий формат повідомлення";
    case Error::ReplayDetected:
        return "виявлено повтор повідомлення (replay)";
    case Error::NetworkError:
        return "помилка мережі або розрив з'єднання";
    default:
        return "невідома помилка";
    }
}

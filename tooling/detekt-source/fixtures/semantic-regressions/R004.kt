package fixture
fun checked(value: Int, message: String?) {
    if (value < 0) throw IllegalArgumentException(message)
}

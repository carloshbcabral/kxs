package fixture
fun checked(value: Int, cause: Throwable) {
    if (value < 0) throw IllegalArgumentException(cause)
}

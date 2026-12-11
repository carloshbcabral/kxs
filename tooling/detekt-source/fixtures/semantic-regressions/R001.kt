package fixture
fun mapped(values: List<Int>) = values.map {
    println(it)
    it + 1
}

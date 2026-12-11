package kotlinxmlsigner.internal.fiscal

internal data class AlphaInvoiceSample(
    val model: NfeDocumentModel,
    val key: String,
    val xml: String,
)

internal fun alphaInvoiceSamples(): List<AlphaInvoiceSample> =
    listOf(alphaNfeInvoice(), alphaNfceInvoice())

private fun alphaNfeInvoice(): AlphaInvoiceSample =
    AlphaInvoiceSample(
        model = NfeDocumentModel.NFE,
        key = "352611A1B2C3D4E5F668550010000000011123456783",
        xml =
            """
            |<NFe xmlns="http://www.portalfiscal.inf.br/nfe">
            |  <infNFe Id="NFe352611A1B2C3D4E5F668550010000000011123456783" versao="4.00">
            |    <ide>
            |      <cUF>35</cUF><cNF>12345678</cNF><natOp>VENDA SINTETICA</natOp>
            |      <mod>55</mod><serie>1</serie><nNF>1</nNF><dhEmi>2026-11-20T12:00:00-03:00</dhEmi>
            |      <tpNF>1</tpNF><idDest>1</idDest><cMunFG>3550308</cMunFG>
            |      <tpImp>1</tpImp><tpEmis>1</tpEmis><cDV>3</cDV><tpAmb>2</tpAmb>
            |      <finNFe>1</finNFe><indFinal>1</indFinal><indPres>1</indPres><procEmi>0</procEmi><verProc>KXS fixture</verProc>
            |    </ide>
            |    <emit>
            |      <CNPJ>A1B2C3D4E5F668</CNPJ><xNome>EMISSOR SINTETICO</xNome>
            |      <enderEmit>
            |        <xLgr>Rua Sintetica</xLgr><nro>1</nro><xBairro>Centro</xBairro>
            |        <cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01000000</CEP>
            |        <cPais>1058</cPais><xPais>Brasil</xPais>
            |      </enderEmit>
            |      <IE>000000000000</IE><CRT>3</CRT>
            |    </emit>
            |    <dest><CPF>00000000000</CPF><xNome>DESTINATARIO SINTETICO</xNome><indIEDest>9</indIEDest></dest>
            |    <det nItem="1">
            |      <prod>
            |        <cProd>SYN-01</cProd><cEAN>SEM GTIN</cEAN><xProd>PRODUTO SINTETICO</xProd>
            |        <NCM>39269090</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom>
            |        <vUnCom>10.00</vUnCom><vProd>10.00</vProd>
            |        <cEANTrib>SEM GTIN</cEANTrib><uTrib>UN</uTrib><qTrib>1.0000</qTrib><vUnTrib>10.00</vUnTrib>
            |        <indTot>1</indTot>
            |      </prod>
            |      <imposto>
            |        <ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>10.00</vBC><pICMS>18.00</pICMS><vICMS>1.80</vICMS></ICMS00></ICMS>
            |        <PIS><PISNT><CST>07</CST></PISNT></PIS>
            |        <COFINS><COFINSNT><CST>07</CST></COFINSNT></COFINS>
            |      </imposto>
            |    </det>
            |    <total><ICMSTot>
            |      <vBC>10.00</vBC><vICMS>1.80</vICMS><vICMSDeson>0.00</vICMSDeson>
            |      <vFCP>0.00</vFCP><vBCST>0.00</vBCST><vST>0.00</vST><vFCPST>0.00</vFCPST><vFCPSTRet>0.00</vFCPSTRet>
            |      <vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc>
            |      <vII>0.00</vII><vIPI>0.00</vIPI><vIPIDevol>0.00</vIPIDevol><vPIS>0.00</vPIS>
            |      <vCOFINS>0.00</vCOFINS><vOutro>0.00</vOutro><vNF>10.00</vNF>
            |    </ICMSTot></total>
            |    <transp><modFrete>9</modFrete></transp>
            |    <pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag>
            |  </infNFe>
            |${"  "}
            |</NFe>
            """
                .trimMargin(),
    )

private fun alphaNfceInvoice(): AlphaInvoiceSample =
    AlphaInvoiceSample(
        model = NfeDocumentModel.NFCE,
        key = "3526119Z8Y7X6W5V4U29650010000000021123456786",
        xml =
            """
            |<NFe xmlns="http://www.portalfiscal.inf.br/nfe">
            |  <infNFe Id="NFe3526119Z8Y7X6W5V4U29650010000000021123456786" versao="4.00">
            |    <ide>
            |      <cUF>35</cUF><cNF>12345678</cNF><natOp>VENDA SINTETICA</natOp>
            |      <mod>65</mod><serie>1</serie><nNF>2</nNF><dhEmi>2026-11-20T12:00:00-03:00</dhEmi>
            |      <tpNF>1</tpNF><idDest>1</idDest><cMunFG>3550308</cMunFG>
            |      <tpImp>4</tpImp><tpEmis>1</tpEmis><cDV>6</cDV><tpAmb>2</tpAmb>
            |      <finNFe>1</finNFe><indFinal>1</indFinal><indPres>1</indPres><procEmi>0</procEmi><verProc>KXS fixture</verProc>
            |    </ide>
            |    <emit>
            |      <CNPJ>9Z8Y7X6W5V4U29</CNPJ><xNome>EMISSOR SINTETICO</xNome>
            |      <enderEmit>
            |        <xLgr>Rua Sintetica</xLgr><nro>1</nro><xBairro>Centro</xBairro>
            |        <cMun>3550308</cMun><xMun>Sao Paulo</xMun><UF>SP</UF><CEP>01000000</CEP>
            |        <cPais>1058</cPais><xPais>Brasil</xPais>
            |      </enderEmit>
            |      <IE>000000000000</IE><CRT>3</CRT>
            |    </emit>
            |${"    "}
            |    <det nItem="1">
            |      <prod>
            |        <cProd>SYN-01</cProd><cEAN>SEM GTIN</cEAN><xProd>PRODUTO SINTETICO</xProd>
            |        <NCM>39269090</NCM><CFOP>5102</CFOP><uCom>UN</uCom><qCom>1.0000</qCom>
            |        <vUnCom>10.00</vUnCom><vProd>10.00</vProd>
            |        <cEANTrib>SEM GTIN</cEANTrib><uTrib>UN</uTrib><qTrib>1.0000</qTrib><vUnTrib>10.00</vUnTrib>
            |        <indTot>1</indTot>
            |      </prod>
            |      <imposto>
            |        <ICMS><ICMS00><orig>0</orig><CST>00</CST><modBC>3</modBC><vBC>10.00</vBC><pICMS>18.00</pICMS><vICMS>1.80</vICMS></ICMS00></ICMS>
            |        <PIS><PISNT><CST>07</CST></PISNT></PIS>
            |        <COFINS><COFINSNT><CST>07</CST></COFINSNT></COFINS>
            |      </imposto>
            |    </det>
            |    <total><ICMSTot>
            |      <vBC>10.00</vBC><vICMS>1.80</vICMS><vICMSDeson>0.00</vICMSDeson>
            |      <vFCP>0.00</vFCP><vBCST>0.00</vBCST><vST>0.00</vST><vFCPST>0.00</vFCPST><vFCPSTRet>0.00</vFCPSTRet>
            |      <vProd>10.00</vProd><vFrete>0.00</vFrete><vSeg>0.00</vSeg><vDesc>0.00</vDesc>
            |      <vII>0.00</vII><vIPI>0.00</vIPI><vIPIDevol>0.00</vIPIDevol><vPIS>0.00</vPIS>
            |      <vCOFINS>0.00</vCOFINS><vOutro>0.00</vOutro><vNF>10.00</vNF>
            |    </ICMSTot></total>
            |    <transp><modFrete>9</modFrete></transp>
            |    <pag><detPag><tPag>01</tPag><vPag>10.00</vPag></detPag></pag>
            |  </infNFe>
            |  <infNFeSupl><qrCode>https://example.invalid/nfce?p=3526119Z8Y7X6W5V4U29650010000000021123456786|3|2</qrCode><urlChave>https://example.invalid/nfce</urlChave></infNFeSupl>
            |</NFe>
            """
                .trimMargin(),
    )

internal const val ALPHA_CANCELLATION_XML: String =
    """<envEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><evento versao="1.00"><infEvento Id="ID110111352611A1B2C3D4E5F66855001000000001112345678301"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>A1B2C3D4E5F668</CNPJ><chNFe>352611A1B2C3D4E5F668550010000000011123456783</chNFe><dhEvento>2026-11-20T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Justificativa sintetica para cancelamento</xJust></detEvento></infEvento></evento><evento versao="1.00"><infEvento Id="ID1101113526119Z8Y7X6W5V4U2965001000000002112345678601"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>9Z8Y7X6W5V4U29</CNPJ><chNFe>3526119Z8Y7X6W5V4U29650010000000021123456786</chNFe><dhEvento>2026-11-20T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Justificativa sintetica para cancelamento</xJust></detEvento></infEvento></evento></envEvento>"""

internal val alphaInvalidKeys: Map<String, String> =
    mapOf(
        "ALPHA_BEFORE_CNPJ_REJECTED" to "35261AA1B2C3D4E5F668550010000000011123456781",
        "ALPHA_IN_CNPJ_CHECK_DIGITS_REJECTED" to "352611A1B2C3D4E5F6A8550010000000011123456783",
        "ALPHA_IN_NUMERIC_CODE_REJECTED" to "352611A1B2C3D4E5F6685500100000000111234567B5",
        "LOWERCASE_CNPJ_REJECTED" to "352611a1B2C3D4E5F668550010000000011123456789",
        "NON_ASCII_CNPJ_REJECTED" to "352611Ａ1B2C3D4E5F668550010000000011123456785",
        "NON_ASCII_DIGIT_REJECTED" to "3526１1A1B2C3D4E5F668550010000000011123456782",
    )

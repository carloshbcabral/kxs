package kotlinxmlsigner.qualification.xades

import kotlinxmlsigner.fiscal.NfeCancellationEvent
import kotlinxmlsigner.fiscal.NfeModel
import kotlinxmlsigner.fiscal.NfeNumberRange
import kotlinxmlsigner.fiscal.NfeOperation

private data class AlphaInvoiceSample(val model: NfeModel, val key: String, val xml: String)

private fun alphaNfeSample(): AlphaInvoiceSample =
    AlphaInvoiceSample(
        model = NfeModel.NFE,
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

private fun alphaNfceSample(): AlphaInvoiceSample =
    AlphaInvoiceSample(
        model = NfeModel.NFCE,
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

private const val ALPHA_CANCELLATION_XML: String =
    """<envEvento xmlns="http://www.portalfiscal.inf.br/nfe" versao="1.00"><idLote>1</idLote><evento versao="1.00"><infEvento Id="ID110111352611A1B2C3D4E5F66855001000000001112345678301"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>A1B2C3D4E5F668</CNPJ><chNFe>352611A1B2C3D4E5F668550010000000011123456783</chNFe><dhEvento>2026-11-20T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Justificativa sintetica para cancelamento</xJust></detEvento></infEvento></evento><evento versao="1.00"><infEvento Id="ID1101113526119Z8Y7X6W5V4U2965001000000002112345678601"><cOrgao>35</cOrgao><tpAmb>2</tpAmb><CNPJ>9Z8Y7X6W5V4U29</CNPJ><chNFe>3526119Z8Y7X6W5V4U29650010000000021123456786</chNFe><dhEvento>2026-11-20T12:00:00-03:00</dhEvento><tpEvento>110111</tpEvento><nSeqEvento>1</nSeqEvento><verEvento>1.00</verEvento><detEvento versao="1.00"><descEvento>Cancelamento</descEvento><nProt>135260000000001</nProt><xJust>Justificativa sintetica para cancelamento</xJust></detEvento></infEvento></evento></envEvento>"""

internal data class PublicFiscalSample(
    val artifactName: String,
    val label: String,
    val operation: NfeOperation,
    val xml: String,
    val references: List<String>,
    val sourceEvents: List<NfeCancellationEvent>? = null,
)

internal fun publicFiscalSamples(): List<PublicFiscalSample> {
    val invoices =
        listOf(alphaNfeSample(), alphaNfceSample()).map { invoice ->
            val modelName = if (invoice.model == NfeModel.NFE) "55" else "65"
            PublicFiscalSample(
                artifactName = "model-$modelName",
                label = "PUBLIC_FISCAL_INVOICE_${modelName}_VERIFIED",
                operation = NfeOperation.Invoice(invoice.key, invoice.model),
                xml = invoice.xml,
                references = listOf("#NFe" + invoice.key),
            )
        }
    val callerEvents =
        listOf(alphaNfeSample(), alphaNfceSample())
            .map { invoice -> NfeCancellationEvent(invoice.key, invoice.model, 1) }
            .toMutableList()
    val batch = NfeOperation.CancellationBatch(callerEvents)
    callerEvents.clear()
    val cancellation =
        PublicFiscalSample(
            artifactName = "batch-alpha",
            label = "PUBLIC_FISCAL_CANCELLATION_BATCH_VERIFIED",
            operation = batch,
            xml = ALPHA_CANCELLATION_XML,
            references =
                listOf(alphaNfeSample(), alphaNfceSample()).map { invoice ->
                    "#ID110111" + invoice.key + "01"
                },
            sourceEvents = callerEvents,
        )
    val inutilizationId = "ID3526A1B2C3D4E5F60165001000000023000000025"
    val inutilizationOperation =
        NfeOperation.Inutilization(
            stateCode = "35",
            year = "26",
            cnpj = "A1B2C3D4E5F601",
            model = NfeModel.NFCE,
            range = NfeNumberRange(series = 1, firstNumber = 23, lastNumber = 25),
            environment = "2",
        )
    val inutilizationXml =
        """
        |<inutNFe xmlns="http://www.portalfiscal.inf.br/nfe" versao="4.00"><infInut Id="$inutilizationId"><tpAmb>2</tpAmb>
        |        <xServ>INUTILIZAR</xServ><cUF>35</cUF><ano>26</ano><CNPJ>A1B2C3D4E5F601</CNPJ><mod>65</mod>
        |        <serie>1</serie><nNFIni>23</nNFIni><nNFFin>25</nNFFin>
        |        <xJust>Justificativa sintetica para inutilizacao</xJust></infInut></inutNFe>
        """
            .trimMargin()
    val inutilization =
        PublicFiscalSample(
            artifactName = "inut-65",
            label = "PUBLIC_FISCAL_INUTILIZATION_VERIFIED",
            operation = inutilizationOperation,
            xml = inutilizationXml,
            references = listOf("#$inutilizationId"),
        )
    return invoices + cancellation + inutilization
}

"""What the frameworks and libraries of Java do with input.

A name with () is an object of a class. kinds gives short names to classes that behave
the same. In args, "this" is the object that the method is called on.
"""

from .weakness_rules import HOST, START, Clean, Rules, Sink, Source

QUERY = Source("Input: parameter of the request", "query")
PATH_PART = Source("Input: part of the path of the request", "path")
BODY = Source("Input: body of the request", "body")
FIELD = Source("Input: field of the request", "field")
HEADER = Source("Input: header of the request", "header")
COOKIE = Source("Input: cookie of the request", "cookie")
FILE = Source("Input: uploaded file", "file")
ENTRY = Source("Input: name of an entry in an archive", "file")

SQL = "Input becomes part of the text of a database command"
SHELL = "Input becomes part of a command that is started"
PROGRAM = "Input chooses the program that is started"
CODE = "Input is run as code or as an expression"
TEMPLATE = "Input is used as the source of a template"
PATH = "Input chooses the path of a file"
FETCH = "Input chooses the address of a request that the server makes"
MARKUP = "Input is written to a page without escaping"
SENT = "Input chooses where the visitor is sent"
LOADED = "Input is loaded with a loader that can create any object"
XML = "Input is read as XML while outside entities are allowed"


def objects(short, *names):
    return {name + "()": short for name in names}


def many(kind, names, sinks):
    return {f"{kind}.{name}": sinks for name in names.split()}


def sql(api, *args, cwe=89):
    return (Sink("sql-injection", args or (0,), SQL, api, cwe=cwe),)


def path(api, *args):
    return (Sink("path-traversal", args or (0,), PATH, api),)


def fetch(api, *args, part=HOST):
    return (Sink("ssrf", args or (0,), FETCH, api, part),)


def runs(api, *args, what=CODE, cwe=94):
    return (Sink("code-injection", args or (0,), what, api, cwe=cwe),)


def loads(api, *args):
    return (Sink("unsafe-deserialization", args or (0,), LOADED, api),)


def shows(api, *args):
    return (Sink("xss", args or (0,), MARKUP, api),)


YAML = (
    Sink(
        *("unsafe-deserialization", (0,), LOADED, "snakeyaml.Yaml"),
        check="Is SnakeYAML older than 2.0? Then a text can create any object.",
    ),
)
ENTITIES = (Sink("unsafe-deserialization", ("*",), XML, "java.XmlParser", cwe=611),)
SPRING = "org.springframework."
SERVLET = "javax.servlet."
LOCATION = "java.Location"  # the header that sends a visitor on
KIND = "servlet.ContentType"
CHOSEN = Sink(
    *("xss", (0,), "Input chooses as what kind of file the answer is shown", KIND),
    check="Can the answer hold text that somebody else wrote? A visitor can have it shown "
    "as a page, and scripts in it then run.",
)
KINDS = {
    **objects(
        "request",
        SERVLET + "http.HttpServletRequest",
        SERVLET + "ServletRequest",
        SERVLET + "http.HttpServletRequestWrapper",
        SPRING + "web.multipart.MultipartHttpServletRequest",
        SPRING + "web.context.request.WebRequest",
        SPRING + "web.context.request.NativeWebRequest",
        SPRING + "web.context.request.ServletRequestAttributes().getRequest",
    ),
    **objects(
        "response", SERVLET + "http.HttpServletResponse", SERVLET + "ServletResponse"
    ),
    "org.apache.struts2.ServletActionContext.getRequest()": "request",
    "org.apache.struts2.ServletActionContext.getResponse()": "response",
    "response.getWriter()": "page",
    "response.getOutputStream()": "page",
    "javax.servlet.jsp.JspWriter()": "page",
    "javax.servlet.jsp.PageContext().getOut()": "page",
    "page.append()": "page",
    "page.printf()": "page",
    **objects(
        "upload",
        SPRING + "web.multipart.MultipartFile",
        SPRING + "web.multipart.commons.CommonsMultipartFile",
        "org.apache.commons.fileupload.FileItem",
        "org.apache.commons.fileupload.FileItemStream",
        "org.apache.commons.fileupload.disk.DiskFileItem",
        SERVLET + "http.Part",
    ),
    "request.getPart()": "upload",
    "request.getFile()": "upload",
    **objects(
        "archive",
        "java.util.zip.ZipEntry",
        "java.util.jar.JarEntry",
        "org.apache.commons.compress.archivers.ArchiveEntry",
        "org.apache.commons.compress.archivers.zip.ZipArchiveEntry",
        "org.apache.commons.compress.archivers.tar.TarArchiveEntry",
        "org.apache.commons.compress.archivers.sevenz.SevenZArchiveEntry",
        "org.apache.tools.zip.ZipEntry",
        "org.apache.tools.tar.TarEntry",
        "java.util.zip.ZipInputStream().getNextEntry",
        "java.util.jar.JarInputStream().getNextJarEntry",
        "net.lingala.zip4j.model.FileHeader",
        "com.github.junrar.rarfile.FileHeader",
    ),
    **objects(
        "statement",
        "java.sql.Statement",
        "java.sql.PreparedStatement",
        "java.sql.CallableStatement",
        "java.sql.Connection().createStatement",
        "connection.createStatement",
        "connection.prepareStatement",
        "connection.prepareCall",
    ),
    **objects(
        "connection",
        "java.sql.Connection",
        "java.sql.DriverManager.getConnection",
        "javax.sql.DataSource().getConnection",
    ),
    **objects(
        "jdbctemplate",
        SPRING + "jdbc.core.JdbcTemplate",
        SPRING + "jdbc.core.JdbcOperations",
        SPRING + "jdbc.core.namedparam.NamedParameterJdbcTemplate",
        SPRING + "jdbc.core.namedparam.NamedParameterJdbcOperations",
        SPRING + "jdbc.core.support.JdbcDaoSupport().getJdbcTemplate",
        SPRING + "jdbc.core.simple.SimpleJdbcTemplate",
        SPRING + "jdbc.core.simple.JdbcClient",
    ),
    **objects("queryrunner", "org.apache.commons.dbutils.QueryRunner"),
    **objects(
        "entities",
        "javax.persistence.EntityManager",
        "org.hibernate.Session",
        "org.hibernate.StatelessSession",
        "org.hibernate.SessionFactory().getCurrentSession",
        "org.hibernate.SessionFactory().openSession",
        "org.hibernate.classic.Session",
        "org.hibernate.SharedSessionContract",
        SPRING + "orm.hibernate5.HibernateTemplate",
        SPRING + "orm.hibernate3.HibernateTemplate",
        SPRING + "orm.hibernate5.support.HibernateDaoSupport().getHibernateTemplate",
        SPRING + "orm.jpa.support.JpaDaoSupport().getJpaTemplate",
    ),
    **objects(
        "wrapper",
        "com.baomidou.mybatisplus.core.conditions.query.QueryWrapper",
        "com.baomidou.mybatisplus.core.conditions.query.LambdaQueryWrapper",
        "com.baomidou.mybatisplus.core.conditions.update.UpdateWrapper",
        "com.baomidou.mybatisplus.core.conditions.update.LambdaUpdateWrapper",
        "com.baomidou.mybatisplus.core.conditions.Wrapper",
        "com.baomidou.mybatisplus.mapper.EntityWrapper",
    ),
    **{
        f"wrapper.{n}()": "wrapper"
        for n in "eq ne like select lambda and or in orderByDesc orderByAsc last".split()
    },
    **objects("file", "java.io.File"),
    **objects(
        "resttemplate",
        SPRING + "web.client.RestTemplate",
        SPRING + "web.client.RestOperations",
        SPRING + "boot.web.client.RestTemplateBuilder().build",
    ),
    **objects(
        "webclient",
        SPRING + "web.reactive.function.client.WebClient",
        SPRING + "web.reactive.function.client.WebClient.create",
        SPRING + "web.client.RestClient",
        SPRING + "web.client.RestClient.create",
        "webclient.get",
        "webclient.post",
        "webclient.put",
        "webclient.delete",
        "webclient.method",
        "webclient.mutate",
    ),
    **objects("process", "java.lang.ProcessBuilder"),
    "java.lang.Runtime.getRuntime()": "runtime",
    "java.lang.Runtime()": "runtime",
    **objects(
        "script",
        "javax.script.ScriptEngine",
        "javax.script.ScriptEngineManager().getEngineByName",
        "javax.script.ScriptEngineManager().getEngineByExtension",
        "javax.script.Compilable",
        "groovy.lang.GroovyShell",
        "groovy.util.Eval",
        "groovy.lang.GroovyClassLoader",
        "bsh.Interpreter",
    ),
    **objects(
        "expression",
        SPRING + "expression.spel.standard.SpelExpressionParser",
        SPRING + "expression.ExpressionParser",
        "org.apache.commons.jexl2.JexlEngine",
        "org.apache.commons.jexl3.JexlEngine",
        "org.apache.commons.jexl3.JexlBuilder().create",
        "javax.el.ExpressionFactory",
        "ognl.OgnlContext",
    ),
    **objects("xstream", "com.thoughtworks.xstream.XStream"),
    **objects("yaml", "org.yaml.snakeyaml.Yaml"),
    **objects(
        "xml",
        "javax.xml.parsers.DocumentBuilder",
        "javax.xml.parsers.DocumentBuilderFactory().newDocumentBuilder",
        "javax.xml.parsers.DocumentBuilderFactory.newInstance().newDocumentBuilder",
        "javax.xml.parsers.SAXParser",
        "javax.xml.parsers.SAXParserFactory().newSAXParser",
        "javax.xml.parsers.SAXParserFactory.newInstance().newSAXParser",
        "org.xml.sax.XMLReader",
        "org.xml.sax.helpers.XMLReaderFactory.createXMLReader",
        "xml.getXMLReader",
        "org.dom4j.io.SAXReader",
        "org.jdom2.input.SAXBuilder",
        "org.jdom.input.SAXBuilder",
        "org.apache.commons.digester3.Digester",
        "org.apache.commons.digester.Digester",
        "nu.xom.Builder",
    ),
    **objects(
        "xmlstream",
        "javax.xml.stream.XMLInputFactory",
        "javax.xml.stream.XMLInputFactory.newInstance",
        "javax.xml.stream.XMLInputFactory.newFactory",
    ),
    **objects(
        "objects",
        "java.io.ObjectInputStream",
        "java.beans.XMLDecoder",
        "com.caucho.hessian.io.HessianInput",
        "com.caucho.hessian.io.Hessian2Input",
    ),
}
REQUEST = {
    **{
        f"request.{n}()": QUERY
        for n in (
            "getParameter getParameterValues getParameterMap getParameterNames "
            "getQueryString getRequestURI getRequestURL getParameters"
        ).split()
    },
    **{f"request.{n}()": PATH_PART for n in ("getPathInfo", "getServletPath")},
    **{f"request.{n}()": HEADER for n in ("getHeader", "getHeaders", "getHeaderNames")},
    "request.getCookies()": COOKIE,
    **{f"request.{n}()": BODY for n in ("getInputStream", "getReader")},
    **{
        f"request.{n}()": FILE
        for n in (
            "getFiles",
            "getFileMap",
            "getParts",
            "getFileNames",
            "getMultiFileMap",
        )
    },
    SPRING + "web.util.WebUtils.getCookie()": COOKIE,
    SPRING + "web.bind.ServletRequestUtils.getStringParameter()": QUERY,
    SPRING + "web.bind.ServletRequestUtils.getRequiredStringParameter()": QUERY,
}
UPLOAD = {
    f"upload.{n}()": FILE
    for n in (
        "getOriginalFilename getSubmittedFileName getInputStream getBytes getString "
        "openStream get"
    ).split()
}
JAXRS = "javax.ws.rs.core."
OTHER = {
    **{
        f"{JAXRS}UriInfo().{n}()": QUERY
        for n in ("getQueryParameters", "getPathParameters", "getPath", "getRequestUri")
    },
    f"{JAXRS}HttpHeaders().getHeaderString()": HEADER,
    f"{JAXRS}HttpHeaders().getRequestHeaders()": HEADER,
    f"{JAXRS}HttpHeaders().getRequestHeader()": HEADER,
    "javax.ws.rs.container.ContainerRequestContext().getHeaderString()": HEADER,
    f"{SPRING}web.reactive.function.server.ServerRequest().queryParam()": QUERY,
    f"{SPRING}web.reactive.function.server.ServerRequest().queryParams()": QUERY,
    f"{SPRING}web.reactive.function.server.ServerRequest().pathVariable()": PATH_PART,
    f"{SPRING}web.reactive.function.server.ServerRequest().bodyToMono()": BODY,
    f"{SPRING}web.reactive.function.server.ServerRequest().headers()": HEADER,
    f"{SPRING}http.server.reactive.ServerHttpRequest().getQueryParams()": QUERY,
    f"{SPRING}http.server.reactive.ServerHttpRequest().getHeaders()": HEADER,
    "io.netty.handler.codec.http.FullHttpRequest().uri()": QUERY,
    "io.netty.handler.codec.http.HttpRequest().uri()": QUERY,
    "io.netty.handler.codec.http.FullHttpRequest().content()": BODY,
    "io.vertx.ext.web.RoutingContext().request().getParam()": QUERY,
    "io.vertx.ext.web.RoutingContext().pathParam()": PATH_PART,
    "io.vertx.ext.web.RoutingContext().body()": BODY,
    "io.vertx.core.http.HttpServerRequest().getParam()": QUERY,
    "io.javalin.http.Context().queryParam()": QUERY,
    "io.javalin.http.Context().formParam()": FIELD,
    "io.javalin.http.Context().pathParam()": PATH_PART,
    "io.javalin.http.Context().body()": BODY,
    "io.javalin.http.Context().header()": HEADER,
    "spark.Request().queryParams()": QUERY,
    "spark.Request().params()": PATH_PART,
    "spark.Request().body()": BODY,
    "spark.Request().headers()": HEADER,
    "com.sun.net.httpserver.HttpExchange().getRequestURI()": QUERY,
    "com.sun.net.httpserver.HttpExchange().getRequestBody()": BODY,
    "archive.getName()": ENTRY,
    "archive.getFileName()": ENTRY,
}
FILES_OF_NIO = {
    **many(
        "java.nio.file.Files",
        "newInputStream newOutputStream newBufferedReader newBufferedWriter readAllBytes "
        "readAllLines readString lines write writeString delete deleteIfExists "
        "createFile createDirectories createDirectory newByteChannel walk list",
        path("nio.Files"),
    ),
    "java.nio.file.Files.copy": path("nio.Files", 0, 1),
    "java.nio.file.Files.move": path("nio.Files", 0, 1),
}
COMMONS = {
    f"{package}.{name}": path("commons-io.FileUtils", *args)
    for package in ("org.apache.commons.io.FileUtils", SPRING + "util.FileSystemUtils")
    for name, args in (
        *((n, (0,)) for n in ("readFileToString", "readFileToByteArray", "readLines")),
        *((n, (0,)) for n in ("writeStringToFile", "writeByteArrayToFile", "write")),
        *((n, (0,)) for n in ("deleteQuietly", "forceDelete", "deleteDirectory")),
        *((n, (0, 1)) for n in ("copyFile", "moveFile", "copyDirectory")),
        *((n, (0,)) for n in ("openInputStream", "openOutputStream", "forceMkdir")),
        *((n, (1,)) for n in ("copyInputStreamToFile", "copyToFile", "copyURLToFile")),
        *((n, (0,)) for n in ("deleteRecursively", "writeLines")),
    )
}
SINKS = {
    # Databases
    **many(
        "statement",
        "execute executeQuery executeUpdate executeLargeUpdate addBatch",
        sql("jdbc.Statement"),
    ),
    **many(
        "connection", "prepareStatement prepareCall nativeSQL", sql("jdbc.Connection")
    ),
    **many(
        "jdbctemplate",
        "query queryForObject queryForList queryForMap queryForRowSet queryForStream "
        "queryForInt queryForLong update execute batchUpdate sql",
        sql("spring.JdbcTemplate"),
    ),
    **many(
        "queryrunner", "query update insert execute", sql("dbutils.QueryRunner", 0, 1)
    ),
    **many(
        "entities",
        "createQuery createNativeQuery createSQLQuery createMutationQuery "
        "createNativeMutationQuery createSelectionQuery find bulkUpdate",
        sql("jpa.EntityManager"),
    ),
    "entities.find": (),
    "org.hibernate.criterion.Restrictions.sqlRestriction": sql(
        "hibernate.Restrictions"
    ),
    "org.hibernate.annotations.Formula": (),
    SPRING + "data.jpa.domain.JpaSort.unsafe": sql("spring.JpaSort", "*"),
    **many("wrapper", "last apply having inSql notInSql exists notExists", ()),
    **{
        f"wrapper.{n}": sql("mybatis-plus.Wrapper", *a)
        for n, a in (
            ("last", (0,)),
            ("apply", (0,)),
            ("having", (0,)),
            ("exists", (0,)),
            ("notExists", (0,)),
            ("inSql", (1,)),
            ("notInSql", (1,)),
            ("setSql", (0,)),
            ("orderByAsc", ("*",)),
            ("orderByDesc", ("*",)),
            ("groupBy", ("*",)),
        )
    },
    "wrapper.orderBy": sql("mybatis-plus.Wrapper", 2),
    "org.jooq.impl.DSL.field": sql("jooq.DSL"),
    "org.jooq.impl.DSL.condition": sql("jooq.DSL"),
    "org.jooq.impl.DSL.table": sql("jooq.DSL"),
    "org.jooq.DSLContext().fetch": sql("jooq.DSLContext"),
    "org.jooq.DSLContext().execute": sql("jooq.DSLContext"),
    "org.jooq.DSLContext().query": sql("jooq.DSLContext"),
    SPRING + "data.mongodb.core.query.BasicQuery": sql("mongodb.BasicQuery", cwe=943),
    "com.mongodb.BasicDBObject.parse": sql("mongodb.parse", cwe=943),
    "org.bson.Document.parse": sql("mongodb.parse", cwe=943),
    # Programs
    "runtime.exec": (Sink("command-injection", (0,), SHELL, "java.Runtime.exec"),),
    "java.lang.ProcessBuilder": (
        Sink("command-injection", ("*",), SHELL, "java.ProcessBuilder"),
    ),
    "process.command": (
        Sink("command-injection", ("*",), SHELL, "java.ProcessBuilder"),
    ),
    "org.apache.commons.exec.CommandLine.parse": (
        Sink("command-injection", (0,), SHELL, "commons-exec.CommandLine"),
    ),
    "org.apache.commons.exec.CommandLine": (
        Sink("command-injection", (0,), PROGRAM, "commons-exec.CommandLine", START),
    ),
    "cn.hutool.core.util.RuntimeUtil.exec": (
        Sink("command-injection", ("*",), SHELL, "hutool.RuntimeUtil"),
    ),
    # Code
    **many(
        "script",
        "eval compile parse evaluate parseClass me x",
        runs("java.ScriptEngine"),
    ),
    "groovy.util.Eval.me": runs("groovy.Eval"),
    "groovy.util.Eval.x": runs("groovy.Eval", 1),
    **many(
        "expression",
        "parseExpression createExpression createScript createValueExpression "
        "createMethodExpression",
        runs("spring.SpelExpressionParser", 0, 1),
    ),
    "ognl.Ognl.getValue": runs("ognl.Ognl"),
    "ognl.Ognl.parseExpression": runs("ognl.Ognl"),
    "ognl.Ognl.setValue": runs("ognl.Ognl"),
    "org.mvel2.MVEL.eval": runs("mvel.MVEL"),
    "org.mvel2.MVEL.compileExpression": runs("mvel.MVEL"),
    "org.mvel2.MVEL.executeExpression": runs("mvel.MVEL"),
    "com.googlecode.aviator.AviatorEvaluator.execute": runs("aviator.AviatorEvaluator"),
    "com.googlecode.aviator.AviatorEvaluator.compile": runs("aviator.AviatorEvaluator"),
    "org.apache.velocity.app.Velocity.evaluate": runs(
        "velocity.evaluate", 3, what=TEMPLATE, cwe=1336
    ),
    "org.apache.velocity.app.VelocityEngine().evaluate": runs(
        "velocity.evaluate", 3, what=TEMPLATE, cwe=1336
    ),
    "freemarker.template.Template": runs(
        "freemarker.Template", 1, what=TEMPLATE, cwe=1336
    ),
    "freemarker.cache.StringTemplateLoader().putTemplate": runs(
        "freemarker.Template", 1, what=TEMPLATE, cwe=1336
    ),
    **{
        n: (
            Sink(
                "code-injection",
                (0,),
                "Input chooses the class that is loaded",
                a,
                START,
            ),
        )
        for n, a in (
            ("java.lang.Class.forName", "java.Class.forName"),
            ("java.lang.ClassLoader().loadClass", "java.ClassLoader"),
            (
                "java.lang.Thread.currentThread().getContextClassLoader().loadClass",
                "java.ClassLoader",
            ),
        )
    },
    # Files
    **FILES_OF_NIO,
    **COMMONS,
    **{
        name: path("java.io", 0)
        for name in (
            "java.io.FileInputStream",
            "java.io.FileOutputStream",
            "java.io.FileReader",
            "java.io.FileWriter",
            "java.io.RandomAccessFile",
            "java.util.zip.ZipFile",
        )
    },
    "file.delete": path("java.io.File", "this"),
    "file.deleteOnExit": path("java.io.File", "this"),
    "file.createNewFile": path("java.io.File", "this"),
    "file.listFiles": path("java.io.File", "this"),
    "file.renameTo": path("java.io.File", "this", 0),
    "upload.transferTo": path("spring.MultipartFile"),
    "upload.write": path("servlet.Part"),
    SPRING + "core.io.FileSystemResource": path("spring.FileSystemResource"),
    SPRING + "util.FileCopyUtils.copy": path("spring.FileCopyUtils", 0, 1),
    "com.google.common.io.Files.toByteArray": path("guava.Files"),
    "com.google.common.io.Files.write": path("guava.Files", 1),
    "cn.hutool.core.io.FileUtil.del": path("hutool.FileUtil"),
    "cn.hutool.core.io.FileUtil.readBytes": path("hutool.FileUtil"),
    "cn.hutool.core.io.FileUtil.readUtf8String": path("hutool.FileUtil"),
    "cn.hutool.core.io.FileUtil.getInputStream": path("hutool.FileUtil"),
    "cn.hutool.core.io.FileUtil.writeBytes": path("hutool.FileUtil", 1),
    # Requests that the server makes
    "java.net.URL().openConnection": fetch("java.URL", "this"),
    "java.net.URL().openStream": fetch("java.URL", "this"),
    "java.net.URL().getContent": fetch("java.URL", "this"),
    "org.apache.commons.io.IOUtils.toString": fetch("java.URL"),
    "org.apache.commons.io.IOUtils.toByteArray": fetch("java.URL"),
    "org.apache.commons.io.FileUtils.copyURLToFile": fetch("java.URL"),
    "javax.imageio.ImageIO.read": fetch("java.URL"),
    **many(
        "resttemplate",
        "getForObject getForEntity postForObject postForEntity postForLocation put delete "
        "exchange execute headForHeaders optionsForAllow patchForObject",
        fetch("spring.RestTemplate"),
    ),
    "webclient.uri": fetch("spring.WebClient"),
    SPRING + "web.reactive.function.client.WebClient.create": fetch("spring.WebClient"),
    **{
        f"org.apache.{package}.{name}": fetch("apache.HttpClient")
        for package in (
            "http.client.methods",
            "hc.client5.http.classic.methods",
            "commons.httpclient.methods",
        )
        for name in (
            "HttpGet HttpPost HttpPut HttpDelete HttpHead HttpPatch HttpOptions "
            "GetMethod PostMethod PutMethod"
        ).split()
    },
    "org.apache.http.client.fluent.Request.Get": fetch("apache.HttpClient"),
    "org.apache.http.client.fluent.Request.Post": fetch("apache.HttpClient"),
    "okhttp3.Request.Builder().url": fetch("okhttp.Request"),
    "java.net.http.HttpRequest.newBuilder": fetch("java.HttpClient"),
    "java.net.http.HttpRequest.newBuilder().uri": fetch("java.HttpClient"),
    "org.jsoup.Jsoup.connect": fetch("jsoup.connect"),
    **{
        f"cn.hutool.http.{n}": fetch("hutool.HttpUtil")
        for n in (
            "HttpUtil.get HttpUtil.post HttpUtil.createGet HttpUtil.createPost "
            "HttpUtil.downloadFile HttpUtil.downloadBytes HttpUtil.downloadString "
            "HttpRequest.get HttpRequest.post HttpRequest"
        ).split()
    },
    # Pages and redirects
    **many(
        "page", "write print println append printf format", shows("servlet.Writer", "*")
    ),
    "response.sendRedirect": (
        Sink("open-redirect", (0,), SENT, "servlet.sendRedirect", HOST),
    ),
    SPRING + "web.servlet.view.RedirectView": (
        Sink("open-redirect", (0,), SENT, "spring.RedirectView", HOST),
    ),
    **{
        name: (Sink("open-redirect", (place,), SENT, LOCATION, HOST),)
        for name, place in (
            ("response.setHeader", 1),
            ("response.addHeader", 1),
            (SPRING + "http.ResponseEntity.status().location", 0),
            (SPRING + "http.ResponseEntity.status().header", 1),
            (SPRING + "http.HttpHeaders().setLocation", 0),
            (SPRING + "http.HttpHeaders().set", 1),
            (SPRING + "http.HttpHeaders().add", 1),
            (JAXRS + "Response.seeOther", 0),
            (JAXRS + "Response.temporaryRedirect", 0),
            (JAXRS + "Response.status().location", 0),
            (JAXRS + "Response.status().header", 1),
        )
    },
    "response.setContentType": (CHOSEN,),
    # Objects from text or bytes
    **many(
        "objects", "readObject readUnshared", loads("java.ObjectInputStream", "this")
    ),
    "xstream.fromXML": loads("xstream.XStream"),
    **many("yaml", "load loadAs loadAll", YAML),
    **many("xml", "parse read build", ENTITIES),
    **many("xmlstream", "createXMLStreamReader createXMLEventReader", ENTITIES),
    "org.apache.commons.lang.SerializationUtils.deserialize": loads(
        "commons-lang.SerializationUtils"
    ),
    "org.apache.commons.lang3.SerializationUtils.deserialize": loads(
        "commons-lang.SerializationUtils"
    ),
    SPRING + "util.SerializationUtils.deserialize": loads("spring.SerializationUtils"),
}
FILE_RULES = frozenset(("path-traversal",))
WEB = frozenset(("ssrf", "open-redirect"))
PAGE = frozenset(("xss",))


def each(names, clean):
    return dict.fromkeys(names, clean)


CLEANERS = {
    **each(
        (
            "com.fasterxml.jackson.databind.ObjectMapper().writeValueAsString",
            "com.fasterxml.jackson.databind.ObjectMapper().writeValueAsBytes",
            "com.alibaba.fastjson.JSON.toJSONString",
            "com.alibaba.fastjson.JSONObject.toJSONString",
            "com.alibaba.fastjson2.JSON.toJSONString",
            "com.google.gson.Gson().toJson",
            "cn.hutool.json.JSONUtil.toJsonStr",
            "org.apache.commons.text.StringEscapeUtils.escapeJson",
        ),
        Clean(frozenset(("json",))),
    ),
    **each(
        (
            "org.apache.commons.io.FilenameUtils.getName",
            "org.apache.commons.io.FilenameUtils.getExtension",
            "org.apache.commons.io.FilenameUtils.getBaseName",
            SPRING + "util.StringUtils.getFilenameExtension",
            SPRING + "util.StringUtils.getFilename",
            "cn.hutool.core.io.FileUtil.extName",
            "cn.hutool.core.io.FileUtil.getSuffix",
            "cn.hutool.core.io.FileUtil.mainName",
            "file.getName",
            "java.io.File.createTempFile",
            "java.nio.file.Files.createTempFile",
            "cn.hutool.core.io.FileNameUtil.extName",
            "cn.hutool.core.io.FileNameUtil.getSuffix",
            "com.google.common.io.Files.getFileExtension",
            "java.nio.file.Path().getFileName",
        ),
        Clean(FILE_RULES),
    ),
    **each(
        (
            SPRING + "web.util.HtmlUtils.htmlEscape",
            SPRING + "web.util.JavaScriptUtils.javaScriptEscape",
            "org.apache.commons.lang.StringEscapeUtils.escapeHtml",
            "org.apache.commons.lang.StringEscapeUtils.escapeXml",
            "org.apache.commons.lang.StringEscapeUtils.escapeJavaScript",
            "org.apache.commons.lang3.StringEscapeUtils.escapeHtml4",
            "org.apache.commons.lang3.StringEscapeUtils.escapeHtml3",
            "org.apache.commons.lang3.StringEscapeUtils.escapeXml",
            "org.apache.commons.lang3.StringEscapeUtils.escapeXml10",
            "org.apache.commons.lang3.StringEscapeUtils.escapeXml11",
            "org.apache.commons.lang3.StringEscapeUtils.escapeEcmaScript",
            "org.apache.commons.text.StringEscapeUtils.escapeHtml4",
            "org.apache.commons.text.StringEscapeUtils.escapeHtml3",
            "org.apache.commons.text.StringEscapeUtils.escapeXml10",
            "org.apache.commons.text.StringEscapeUtils.escapeXml11",
            "org.apache.commons.text.StringEscapeUtils.escapeEcmaScript",
            "org.jsoup.Jsoup.clean",
            "org.owasp.encoder.Encode.forHtml",
            "org.owasp.encoder.Encode.forHtmlContent",
            "org.owasp.encoder.Encode.forHtmlAttribute",
            "org.owasp.encoder.Encode.forJavaScript",
            "org.owasp.encoder.Encode.forUriComponent",
            "org.owasp.html.PolicyFactory().sanitize",
            "cn.hutool.core.util.EscapeUtil.escapeHtml4",
            "cn.hutool.http.HtmlUtil.escape",
            "cn.hutool.http.HtmlUtil.filter",
            "cn.hutool.http.HtmlUtil.cleanHtmlTag",
            "com.google.common.html.HtmlEscapers.htmlEscaper().escape",
            "org.owasp.esapi.ESAPI.encoder().encodeForHTML",
            "org.owasp.esapi.ESAPI.encoder().encodeForHTMLAttribute",
            "org.owasp.esapi.ESAPI.encoder().encodeForJavaScript",
        ),
        Clean(PAGE),
    ),
    **each(
        (
            "java.net.URLEncoder.encode",
            SPRING + "web.util.UriUtils.encode",
            SPRING + "web.util.UriUtils.encodePathSegment",
            SPRING + "web.util.UriUtils.encodeQueryParam",
            "org.apache.commons.codec.binary.Base64.encodeBase64String",
            "java.util.Base64.getEncoder().encodeToString",
            "org.apache.commons.codec.digest.DigestUtils.md5Hex",
            "org.apache.commons.codec.digest.DigestUtils.sha1Hex",
            "org.apache.commons.codec.digest.DigestUtils.sha256Hex",
            SPRING + "util.DigestUtils.md5DigestAsHex",
            "org.apache.commons.codec.binary.Hex.encodeHexString",
            "java.security.MessageDigest().digest",
            "javax.crypto.Mac().doFinal",
        ),
        Clean(),
    ),
    "org.owasp.esapi.ESAPI.encoder().encodeForSQL": Clean(
        frozenset(("sql-injection",))
    ),
    "cn.hutool.db.sql.SqlUtil.removeOuterOrderBy": Clean(frozenset(())),
    "org.springframework.security.crypto.password.PasswordEncoder().encode": Clean(),
}
RULES = Rules(
    "java",
    {**REQUEST, **UPLOAD, **OTHER},
    SINKS,
    CLEANERS,
    kinds=KINDS,
    drops=frozenset(
        (
            "java.lang.System.getProperty",
            "java.lang.System.getenv",
            "java.lang.System.identityHashCode",
        )
    ),
)


def types():
    """The full names of library classes that a rule mentions."""
    found = set()
    for table in (KINDS, RULES.sources, SINKS, CLEANERS):
        for name in table:
            parts = name.split(".")
            for number, part in enumerate(parts):
                if part[:1].isupper():
                    found.add(".".join(parts[: number + 1]).partition("(")[0])
                    break
    return frozenset(found) | EXTRA_TYPES


EXTRA_TYPES = frozenset(
    (
        *("java.io.PrintWriter", "java.io.InputStream", "java.io.OutputStream"),
        *("java.nio.file.Path", "java.nio.file.Paths", "java.net.URI"),
        *("java.util.Random", "java.security.SecureRandom", "java.util.Map"),
        *("java.util.List", "java.util.regex.Pattern"),
        *("javax.servlet.http.HttpSession", "javax.servlet.http.HttpServlet"),
        *("javax.servlet.http.Cookie", "javax.servlet.Filter"),
        *(
            "org.springframework.web.bind.annotation." + n
            for n in (
                "RestController RequestMapping GetMapping PostMapping PutMapping "
                "DeleteMapping PatchMapping RequestParam PathVariable RequestBody "
                "RequestHeader CookieValue ModelAttribute ResponseBody"
            ).split()
        ),
        *(
            "javax.ws.rs." + n
            for n in (
                "Path GET POST PUT DELETE PATCH HEAD QueryParam PathParam FormParam "
                "HeaderParam CookieParam MatrixParam BeanParam Produces Consumes"
            ).split()
        ),
    )
)
START = START
